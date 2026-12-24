//! The Linux half of a group's pass: the listing from `/proc`, and what a pidfd makes possible.

use std::os::fd::BorrowedFd;
use std::sync::Arc;

use super::{
    failed_listing, judge, probed, reach, resend_sigkill, resend_through, root_check_before_send, second_look, unread,
    GroupState, Listing, ListingFailure, Member, MemberOutcome, Pass, RefusedListing, RootLook, RootPlace, SecondLook,
};
use crate::containment::{unix, MemberName, Root};
use crate::error::Error;
use crate::identity::{Kernel, Liveness, ProcessId, RawPid};
use crate::os_process::{OpenFailure, OsProcess};

/// A pid of the group that no identity could be made for, and why.
#[derive(Debug)]
pub(crate) struct NumberedMember {
    pub(crate) pid: RawPid,
    pub(crate) why: Error,
}

impl NumberedMember {
    pub(super) fn pid(&self) -> RawPid {
        self.pid
    }
}

/// How a pass holds a process of the group.
pub(super) enum Handle<'a> {
    /// A listed member, by its identity: its pidfd is opened for the resend or the probe.
    Listed(ProcessId),
    /// A listed pid with no identity: its pidfd, opened by its number while that was in the group.
    Numbered { pid: RawPid, os: Box<dyn OsProcess + 'a> },
    /// The root, by its own pidfd, for a cooperative signal. After a `SIGKILL`, `settle_root` settles it.
    Root { pid: RawPid, pidfd: BorrowedFd<'a> },
}

impl Handle<'_> {
    pub(super) fn listed(member: Member) -> Self {
        Handle::Listed(member.id)
    }

    pub(super) fn pid(&self) -> RawPid {
        match self {
            Handle::Listed(id) => id.pid(),
            Handle::Numbered { pid, .. } | Handle::Root { pid, .. } => *pid,
        }
    }

    /// [`Member::system`].
    pub(super) fn system(&self) -> bool {
        false
    }

    pub(super) fn liveness(&self, pass: &Pass<'_>) -> Liveness {
        match self {
            Handle::Listed(id) => id.is_alive_with(pass.kernel),
            Handle::Numbered { pid, os } => pidfd_liveness(*pid, os.os_handle()),
            Handle::Root { pid, pidfd } => pidfd_liveness(*pid, *pidfd),
        }
    }

    /// The `SIGKILL` resend.
    pub(super) fn resend(&self, pass: &Pass<'_>) -> Option<MemberOutcome> {
        match self {
            Handle::Listed(id) => resend_sigkill(pass.kernel, *id, pass.root),
            Handle::Numbered { pid, os } => resend_through(&**os, *pid, pass.root),
            Handle::Root { .. } => unreachable!("a SIGKILL pass judges no root: settle_root sends to it"),
        }
    }

    /// Signal 0 through the pidfd. The root's own names it exactly. The listing found any other by the group's number,
    /// so the root's check goes first: it shows whether that number is still the root's group. A listed member that
    /// cannot be opened is not probed by its bare pid: it is not assessed, for the open's error.
    pub(super) fn probe(&self, pass: &Pass<'_>) -> Option<MemberOutcome> {
        let pid = self.pid();
        if !matches!(self, Handle::Root { .. }) {
            if let Err(stopped) = root_check_before_send(pass.root, pid, None) {
                return stopped;
            }
        }
        let opened;
        let pidfd = match self {
            Handle::Listed(id) => {
                opened = match crate::os_process::open_with(pass.kernel, *id) {
                    Ok(Some(os)) => os,
                    Ok(None) => return Some(MemberOutcome::Ended),
                    Err(failure) => return Some(MemberOutcome::not_assessed(failure.into_open_error())),
                };
                opened.os_handle()
            }
            Handle::Numbered { os, .. } => os.os_handle(),
            Handle::Root { pidfd, .. } => *pidfd,
        };
        Some(probed(pass, pid, unix::Sys::Pidfd(pidfd, 0)))
    }

    /// The process's group, then whether it runs.
    pub(super) fn second_look(&self, pass: &Pass<'_>) -> SecondLook {
        let pid = match self {
            Handle::Listed(id) => return second_look(pass.kernel, *id, pass.pgid),
            Handle::Numbered { pid, .. } | Handle::Root { pid, .. } => *pid,
        };
        match number_in_group(pass.kernel, pass.pgid, pid) {
            Some(true) => SecondLook::Member(self.liveness(pass)),
            Some(false) => SecondLook::Outside,
            None => SecondLook::Unread(self.liveness(pass)),
        }
    }

    /// The name that `outcome` is recorded under. A numbered member has one only where the resend was delivered to it,
    /// for the kill's wait: the identity its pidfd tells, or, where that tells none (before Linux 6.9, or its inode
    /// cannot be read), its number in the group.
    pub(super) fn name(&self, pass: &Pass<'_>, outcome: &MemberOutcome) -> Option<MemberName> {
        let (pid, os) = match self {
            Handle::Listed(id) => return Some(MemberName::Identity(*id)),
            Handle::Numbered { pid, os } if matches!(outcome, MemberOutcome::Delivered) => (*pid, os),
            Handle::Numbered { .. } | Handle::Root { .. } => return None,
        };
        let pgid = pass.pgid;
        Some(match ProcessId::of_pidfd(pass.kernel, pid, os.os_handle()) {
            Ok(Some(id)) => MemberName::Identity(id),
            Ok(None) => MemberName::InGroup { pid, pgid },
            Err(call) => {
                log::debug!(
                    "containment::unix::group: the identity of pid {pid} could not be read from its pidfd, so the \
                     kill's wait finds it by its number in pgid {pgid}: {report}",
                    report = crate::error::Report(&OpenFailure::Call(call).into_open_error())
                );
                MemberName::InGroup { pid, pgid }
            }
        })
    }
}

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
pub(crate) fn members(kernel: &dyn Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
    use crate::identity::pid_file::{self, ReadOutcome};
    use crate::identity::stat_parse::parse_pgrp;
    use crate::identity::{Candidate, GroupRead};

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
            Err(e) => Err((Arc::new(e.into_cause()), false)),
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
        match crate::identity::group_member(kernel, Candidate::HolderOf(pid), pgid as RawPid) {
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
fn list_by_number(
    kernel: &dyn Kernel,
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
                out.numbered.push(NumberedMember { pid, why });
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
fn number_in_group(kernel: &dyn Kernel, pgid: i32, pid: RawPid) -> Option<bool> {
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
fn refused_error(refusal: &crate::identity::Refusal, pgid: i32, pid: Option<RawPid>) -> RefusedListing {
    let at = pid.map_or(String::new(), |pid| format!(" at pid {pid}"));
    RefusedListing {
        op: format!("listing process group {pgid}{at}"),
        platform: "linux",
        detail: refusal.requirement().to_owned(),
        source: Some(Arc::new(refusal.cause())),
    }
}

/// Wraps a refusal as [`ListingFailure::Unsupported`]. Not logged here: the listing's error is its
/// caller's answer, as a [`ListingFailure::Failed`] is, and a drop, which has no caller to answer, logs
/// it in its one teardown warn.
fn refused_listing(pgid: i32, pid: Option<RawPid>, refusal: &crate::identity::Refusal) -> ListingFailure {
    ListingFailure::Unsupported(refused_error(refusal, pgid, pid))
}

/// Whether the process `pid` that `pidfd` holds runs, as the pidfd polls. A poll that fails cannot say.
fn pidfd_liveness(pid: RawPid, pidfd: BorrowedFd<'_>) -> Liveness {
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

/// Whether the number `pid` is known to be free or in another group.
pub(super) fn number_left_group(kernel: &dyn Kernel, pgid: i32, pid: RawPid) -> bool {
    number_in_group(kernel, pgid, pid) == Some(false)
}

/// What the pass's cooperative signal left of `root`: its own pidfd is looked at, probed, and
/// looked at again. The pidfd names the root exactly, so the probe needs no check of the root's number.
///
/// A root in another group is outside the tree, and is not judged: its group is asked before the probe, and again
/// after one that the root did not take.
pub(super) fn judge_root(pass: &Pass<'_>, root: &dyn Root) -> RootLook {
    let Some(own) = root.pidfd() else {
        return RootLook::AsListed;
    };
    let (pid, pgid) = (root.pid(), pass.pgid);
    let outside = || {
        let outside = number_left_group(pass.kernel, pgid, pid);
        if outside {
            log::debug!("containment::unix::group: the root (pid {pid}) is not in pgid {pgid}, so it is not judged");
        }
        outside
    };
    if outside() {
        return RootLook::ByItsHandle(None);
    }
    let outcome = judge(pass, &Handle::Root { pid, pidfd: own.fd });
    if matches!(outcome, Some(MemberOutcome::NotAssessed(_))) && outside() {
        return RootLook::ByItsHandle(None);
    }
    RootLook::ByItsHandle(outcome)
}

/// Reaches each [`numbered`](Listing::numbered) member, opened by its number
/// ([`open_in_group`](crate::os_process::open_in_group)), and gives what the pass finds of each.
///
/// A member that is gone or in another group by the open has no outcome. One that cannot be opened, or whose group
/// is refused, was in the group when it was listed: unassessable, and the pass sends it nothing.
pub(super) fn reach_numbered(
    pass: &Pass<'_>,
    numbered: Vec<NumberedMember>,
    killed: &mut unix::KillReach,
) -> Vec<(RawPid, Option<MemberOutcome>)> {
    let pgid = pass.pgid;
    let mut outcomes = Vec::new();
    for NumberedMember { pid, why } in numbered {
        log::debug!(
            "containment::unix::group: pid {pid} has no identity ({report}), so it is reached by its number in pgid \
             {pgid}",
            report = crate::error::Report(&why)
        );
        let outcome = match crate::os_process::open_in_group(pass.kernel, pid, pgid) {
            Ok(Some(os)) => reach(pass, &Handle::Numbered { pid, os }, killed),
            Ok(None) => {
                log::debug!("containment::unix::group: pid {pid} is gone or no longer in pgid {pgid}: not a survivor");
                None
            }
            Err(failure) => Some(MemberOutcome::not_assessed(failure.into_open_error())),
        };
        outcomes.push((pid, outcome));
    }
    outcomes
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
pub(super) fn unlisted_refuser(kernel: &dyn Kernel, pgid: i32, root: &dyn Root) -> Option<GroupState> {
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
pub(super) fn root_group(kernel: &dyn Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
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
