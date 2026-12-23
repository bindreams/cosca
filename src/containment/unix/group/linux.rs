//! The Linux half of a group's pass: the listing from `/proc`, and what a pidfd makes possible.

use nix::sys::signal::Signal;

use super::*;
use crate::containment::{unix, Root};

/// Linux: scan the checked `/proc` (`identity::linux::proc_view_with`) and keep the entries whose
/// `stat` field 5 is `pgid`. Each such pid is then read by
/// [`group_member`](crate::identity::group_member), with a `stat` of its own, and kept only if that
/// read still shows `pgid`: a pid that changed hands since the scan is no member. There is no narrower
/// kernel interface for process-group membership.
///
/// A `/proc` from another pid namespace is an error naming the view, not an empty group. A
/// [`Refusal`](crate::identity::Refusal), wherever in the listing it is met, is [`ListingFailure::Unsupported`].
/// A pid whose `stat` cannot be read for any other reason (`hidepid=1` hides it, no descriptor is free), in the
/// scan or in its own read, is listed by its number ([`list_by_number`]): leaving it out could clear a live group.
/// One whose scan finds no entry (`ENOENT`/`ESRCH`) exited and is no member. `hidepid=2` and `hidepid=4` leave a hidden
/// pid out of the listing, and a security policy may refuse both a pid's `stat` and its group, so such a member is not found: a
/// limit `Child::kill_tree` states.
pub(crate) fn members(kernel: &dyn crate::identity::Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
    use crate::identity::pid_file::{self, ReadOutcome};
    use crate::identity::stat_parse::parse_pgrp;
    use crate::identity::GroupRead;

    let proc_dir = crate::identity::proc_view_with(kernel)
        .into_dir()
        .map_err(|why| match why.refusal() {
            Some(refusal) => refused_listing(pgid, None, &refusal),
            None => {
                let message = format!(
                    "containment::unix::group::members: {why}, so its process listing says nothing about pgid {pgid}"
                );
                failed_listing(message, why.source.map(Into::into))
            }
        })?;
    let mut out = Listing::default();
    // A listing error makes the whole scan unreliable; propagate it.
    let pids = kernel.pids(&proc_dir).map_err(|failure| match failure.refusal() {
        Some(refusal) => refused_listing(pgid, None, &refusal),
        None => ListingFailure::Failed(failure.into_io()),
    })?;
    for pid in pids {
        let read = match pid_file::read(kernel, &proc_dir, pid, "stat") {
            Ok(ReadOutcome::Read(bytes)) => Ok(bytes),
            Ok(ReadOutcome::Hidden(e)) => Err((Error::io_cause(e), true)),
            Ok(ReadOutcome::Exited(e) | ReadOutcome::Missing(e)) => {
                log::debug!(
                    "containment::unix::group::members: /proc/{pid}/stat unreadable ({report}); excluding it",
                    report = crate::error::Report(&e)
                );
                continue;
            }
            Ok(ReadOutcome::Refused(refusal)) => return Err(refused_listing(pgid, Some(pid), &refusal)),
            Err(e) => Err((std::sync::Arc::new(e.into_cause()), false)),
        };
        let stat = match read {
            Ok(stat) => stat,
            Err((cause, stat_refused)) => {
                let why = Error::Unassessable {
                    detail: format!("pid {pid} could not be read"),
                    source: Some(cause),
                };
                list_by_number(kernel, pgid, pid, why, stat_refused, &mut out)?;
                continue;
            }
        };
        let Some(g) = parse_pgrp(&stat) else {
            // The stat line read but its pgrp field did not parse — a malformed/unexpected
            // record, not evidence this pid belongs to a different group. Visible, not
            // silently folded into "not a member", mirroring the starttime-parse-failure
            // handling three lines below.
            log::debug!(
                "containment::unix::group::members: /proc/{pid}/stat had no parseable pgrp \
                 field; excluding it"
            );
            continue;
        };
        if g != pgid as u32 {
            continue;
        }
        match crate::identity::group_member(kernel, pid, pgid as RawPid) {
            GroupRead::Member { id, system } => out.members.push(Member { id, system }),
            GroupRead::Elsewhere => {
                log::debug!("containment::unix::group::members: pid {pid} is no longer in pgid {pgid}; excluding it");
            }
            GroupRead::Gone => log::debug!("containment::unix::group::members: pid {pid} is gone; excluding it"),
            GroupRead::Unknown(cause) => match cause.into_refusal() {
                Ok(refusal) => return Err(refused_listing(pgid, Some(pid), &refusal)),
                // The scan's `stat` showed the pid in the group.
                Err(cause) => list_by_number(kernel, pgid, pid, unread(pid, cause), false, &mut out)?,
            },
        }
    }
    Ok(out)
}

/// Lists in `out` the listed `pid`, whose `stat` could not be read for `why`, if its number is in group `pgid`
/// ([`Kernel::process_group`](crate::identity::Kernel::process_group), which `/proc` does not decide). Its pidfd
/// tells its identity on Linux 6.9 and later. Before that the identity is in the `stat`, and the pid is
/// [`numbered`](Listing::numbered), as is one whose identity read failed. An identity read that is refused ends the
/// listing.
///
/// A pid whose group cannot be asked is [`unreadable`](Listing::unreadable), unless `stat_refused`: the host refused
/// its `stat` in the scan too, so it tells nothing of the pid, which is skipped. A security policy answers so for
/// every process of another domain, member or not.
///
/// The number is asked again once the identity is made: a process that took the pid outside the group, between
/// the first ask and the identity read, is no member.
pub(super) fn list_by_number(
    kernel: &dyn crate::identity::Kernel,
    pgid: i32,
    pid: RawPid,
    why: Error,
    stat_refused: bool,
    out: &mut Listing,
) -> Result<(), ListingFailure> {
    use crate::identity::Resolved;

    let elsewhere = || {
        log::debug!(
            "containment::unix::group::members: the stat of pid {pid} was not read ({report}), and its number is \
             not in pgid {pgid}; excluding it",
            report = crate::error::Report(&why)
        );
    };
    match number_in_group(kernel, pgid, pid) {
        Some(true) => {}
        Some(false) => {
            elsewhere();
            return Ok(());
        }
        None if stat_refused => {
            log::debug!(
                "containment::unix::group::members: the host refuses the stat of pid {pid} ({report}) and its group, \
                 so whether it is in pgid {pgid} cannot be known; skipping it",
                report = crate::error::Report(&why)
            );
            return Ok(());
        }
        None => {
            out.unreadable.push((pid, why));
            return Ok(());
        }
    }
    let id = match ProcessId::of_with(kernel, pid) {
        (Resolved::Found(id), _) => id,
        (Resolved::Gone, _) => {
            log::debug!("containment::unix::group::members: pid {pid} is gone; excluding it");
            return Ok(());
        }
        (Resolved::Unknown, cause) => match cause.into_refusal() {
            Ok(refusal) => return Err(refused_listing(pgid, Some(pid), &refusal)),
            Err(cause) => {
                // The identity read's own failure (no descriptor for the pidfd) says more than the `stat`'s.
                let why = cause.into_error(&format!("pid {pid}")).unwrap_or(why);
                out.numbered.push((pid, why));
                return Ok(());
            }
        },
    };
    match number_in_group(kernel, pgid, pid) {
        Some(true) => out.members.push(Member { id, system: false }),
        Some(false) => elsewhere(),
        None => out.unreadable.push((pid, why)),
    }
    Ok(())
}

/// Whether the number `pid` is in group `pgid` now; `None` where the kernel refuses to say. A free number is in
/// no group.
pub(super) fn number_in_group(kernel: &dyn crate::identity::Kernel, pgid: i32, pid: RawPid) -> Option<bool> {
    let target = crate::identity::probe::signal_target(pid).and_then(rustix::process::Pid::from_raw);
    debug_assert!(target.is_some(), "/proc listed pid {pid}");
    match crate::os_process::linux::open::group_of_number(kernel, target?) {
        Ok(group) => Some(group == Some(pgid)),
        Err(e) => {
            log::debug!(
                "containment::unix::group::members: getpgid({pid}) failed, so whether it is in pgid {pgid} is not \
                 known: {report}",
                report = crate::error::Report(&e)
            );
            None
        }
    }
}

/// The refused listing of process group `pgid` that `refusal` ended, met at `pid` when it was a member's.
pub(super) fn refused_error(refusal: &crate::identity::Refusal, pgid: i32, pid: Option<RawPid>) -> RefusedListing {
    let at = pid.map_or(String::new(), |pid| format!(" at pid {pid}"));
    RefusedListing {
        op: format!("listing process group {pgid}{at}"),
        platform: "linux",
        detail: refusal.requirement().to_owned(),
        source: Some(std::sync::Arc::new(refusal.cause())),
    }
}

/// Wraps a refusal as [`ListingFailure::Unsupported`]. Not logged here: the listing's error is its
/// caller's answer, as a [`ListingFailure::Failed`] is, and a drop, which has no caller to answer, logs
/// it in its one teardown warn.
pub(super) fn refused_listing(pgid: i32, pid: Option<RawPid>, refusal: &crate::identity::Refusal) -> ListingFailure {
    ListingFailure::Unsupported(refused_error(refusal, pgid, pid))
}

/// Whether the process `pid` that `pidfd` holds runs, as the pidfd polls. A poll that fails cannot say.
pub(super) fn pidfd_liveness(pid: RawPid, pidfd: std::os::fd::BorrowedFd<'_>) -> crate::identity::Liveness {
    use crate::identity::Liveness;
    match crate::os_process::poll::is_readable(pidfd) {
        Ok(true) => Liveness::Dead,
        Ok(false) => Liveness::Alive,
        Err(e) => {
            log::debug!(
                "containment::unix::group: the pidfd of pid {pid} could not be polled for its exit: {report}",
                report = crate::error::Report(&e)
            );
            Liveness::Unknown
        }
    }
}

/// [`second_look`] at the process `pid` that `pidfd` holds: the group of its number, then whether it runs.
pub(super) fn second_look_through(
    kernel: &dyn crate::identity::Kernel,
    pgid: i32,
    pid: RawPid,
    pidfd: std::os::fd::BorrowedFd<'_>,
) -> SecondLook {
    match number_in_group(kernel, pgid, pid) {
        Some(true) => SecondLook::Member(pidfd_liveness(pid, pidfd)),
        Some(false) => SecondLook::Outside,
        None => SecondLook::Unread(pidfd_liveness(pid, pidfd)),
    }
}

/// What the cooperative `signal` sent to group `pgid` left of `root`: its own pidfd `fd` is looked at, probed, and
/// looked at again. The pidfd names the root exactly, so the probe needs no check of the root's number.
///
/// A root in another group is outside the tree, and is not judged: its group is asked before the probe, and again
/// after one that the root did not take.
pub(super) fn probe_root(
    kernel: &dyn crate::identity::Kernel,
    root: &dyn Root,
    fd: std::os::fd::BorrowedFd<'_>,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
) -> MemberOutcome {
    let pid = root.pid();
    let outside = || {
        let outside = number_in_group(kernel, pgid, pid) == Some(false);
        if outside {
            log::debug!("containment::unix::group: the root (pid {pid}) is not in pgid {pgid}, so it is not judged");
        }
        outside
    };
    if outside() {
        return MemberOutcome::NotASurvivor;
    }
    let outcome = classify_member(pid, pidfd_liveness(pid, fd), || {
        probed(pid, unix::Sys::Pidfd(fd, 0), pgid, signal, delivery)
    });
    if matches!(outcome, MemberOutcome::Unassessable(..)) && outside() {
        return MemberOutcome::NotASurvivor;
    }
    reconfirm_survivor(outcome, || second_look_through(kernel, pgid, pid, fd))
}

/// The pass over one [`numbered`](Listing::numbered) member of group `pgid`: opened by its number
/// ([`open_in_group`](crate::os_process::open_in_group)), then looked at, sent the kill or probed, and looked at again
/// through that one pidfd. A delivered `SIGKILL` adds it to `killed`: by the identity its pidfd tells, or, where that
/// tells none (before Linux 6.9, or its inode cannot be read), by its number in the group.
///
/// A member that is gone or in another group by the open is no survivor. One that cannot be opened, or whose group
/// is refused, was in the group when it was listed: unassessable, and sent nothing.
pub(super) fn reach_by_number(
    kernel: &dyn crate::identity::Kernel,
    pid: RawPid,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&dyn Root>,
    killed: &mut unix::KillReach,
) -> MemberOutcome {
    use crate::containment::MemberName;

    let opened = crate::os_process::open_in_group(kernel, pid, pgid);
    let os = match opened.map_err(crate::os_process::OpenFailure::into_open_error) {
        Ok(Some(os)) => os,
        Ok(None) => {
            log::debug!("containment::unix::group: pid {pid} is gone or no longer in pgid {pgid}: not a survivor");
            return MemberOutcome::NotASurvivor;
        }
        Err(e) => return MemberOutcome::Unassessable(pid, e),
    };
    let pidfd = os.os_handle();
    let mut delivered = false;
    let outcome = classify_member(pid, pidfd_liveness(pid, pidfd), || {
        if signal != Signal::SIGKILL {
            return match root_check_before_send(root, pid, None) {
                Err(reached) => reached,
                Ok(()) => probed(pid, unix::Sys::Pidfd(pidfd, 0), pgid, signal, delivery),
            };
        }
        if excluded_from_sigkill_resend(pid, false) {
            return never_resent();
        }
        let reached = resend_through(&*os, pid, root);
        delivered = matches!(reached, Reached::Killed);
        reached
    });
    if delivered {
        killed.members.push(match ProcessId::of_pidfd(kernel, pid, pidfd) {
            Ok(Some(id)) => MemberName::Identity(id),
            Ok(None) => MemberName::InGroup { pid, pgid },
            Err(call) => {
                log::debug!(
                    "containment::unix::group: the identity of pid {pid} could not be read from its pidfd, so the \
                     kill's wait finds it by its number in pgid {pgid}: {report}",
                    report = crate::error::Report(&crate::os_process::OpenFailure::Call(call).into_open_error())
                );
                MemberName::InGroup { pid, pgid }
            }
        });
    }
    reconfirm_survivor(outcome, || second_look_through(kernel, pgid, pid, pidfd))
}

/// The state of group `pgid`, whose listing showed nobody, where `/proc` may hide a member (`hidepid=2` or `4`):
/// `root` is not in the group, and signal 0 to it is refused, or says nothing of a member. `None` where the listing's
/// answer stands: signal 0 is taken or finds the group empty. A root that is in the group, or whose group cannot be
/// asked, could be the one that refuses, so the group is not asked.
///
/// Where the root's check fails, signal 0 goes to the number all the same. Nobody there (`ESRCH`) is an answer: a
/// group with a member keeps its number. Any other may be a stranger's, so the state is the check's failure.
///
/// Asked only where the group's send was not taken. A process that took it takes signal 0 too until it is reaped, so
/// the answer would depend on the moment.
pub(super) fn unlisted_refuser(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> Option<GroupState> {
    use crate::containment::NotItsGroup;
    use nix::errno::Errno;
    if number_in_group(kernel, pgid, root.pid()) != Some(false) {
        return None;
    }
    match unix::send_to_group(pgid, None, Some(root)) {
        Ok(Ok(()) | Err(Errno::ESRCH)) | Err(NotItsGroup::Empty) => None,
        Ok(Err(errno @ (Errno::EPERM | Errno::EACCES))) => Some(GroupState::HiddenRefuser { errno }),
        Ok(Err(e)) => Some(GroupState::Unasked {
            why: "signal 0 to it failed".to_owned(),
            cause: Some(Error::io_cause(e.into())),
        }),
        // Exempt from the check before a send by number: signal 0 delivers nothing, so it cannot harm a stranger.
        Err(why) => match unix::probe_signal(unix::Target::Group, unix::Sys::Group(pgid)) {
            Err(Errno::ESRCH) => None,
            Ok(()) | Err(_) => Some(GroupState::Unasked {
                why: why.to_string(),
                cause: why.cause(),
            }),
        },
    }
}

/// [`root_place`] by the group of `root`'s pid, which named the root if signal 0 through its pidfd finds it
/// unreaped after the read. `EPERM` finds it too: the kernel looks up the process before it checks the permission.
pub(super) fn root_group(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use nix::errno::Errno;
    let pid = root.pid();
    let number = crate::identity::probe::signal_target(pid).and_then(rustix::process::Pid::from_raw);
    let number = number.expect("a root's pid is a process's");
    let group = match crate::os_process::linux::open::group_of_number(kernel, number) {
        Ok(Some(group)) => group,
        Ok(None) => return RootPlace::Exited,
        Err(e) => return RootPlace::Unreadable(Error::Io(e.into())),
    };
    let Some(pidfd) = root.pidfd() else {
        return RootPlace::Unreadable(Error::Unassessable {
            detail: "it has no pidfd to prove its process group by".to_owned(),
            source: None,
        });
    };
    match unix::probe_signal(unix::Target::Leader, unix::Sys::Pidfd(pidfd.fd, 0)) {
        Ok(()) | Err(Errno::EPERM) => {}
        Err(Errno::ESRCH) => return RootPlace::Exited,
        Err(e) => return RootPlace::Unreadable(Error::Io(e.into())),
    }
    if group != pgid {
        return RootPlace::Elsewhere;
    }
    match crate::os_process::poll::is_readable(pidfd.fd) {
        Ok(true) => RootPlace::Exited,
        Ok(false) => RootPlace::Inside,
        // The answer of the send to it then decides.
        Err(e) => {
            log::debug!(
                "containment::unix::group: the pidfd of the root (pid {pid}) could not be polled for its exit: {report}",
                report = crate::error::Report(&e)
            );
            RootPlace::Inside
        }
    }
}
