//! The macOS half of a group's pass: the kernel's own listing of a group, and probes by number.

use super::{
    failed_listing, probed, resend_sigkill, root_check_before_send, second_look, unread, GroupState, Listing,
    ListingFailure, Member, MemberOutcome, Pass, RootLook, RootPlace, SecondLook,
};
use crate::containment::{unix, MemberName, Root};
use crate::error::Error;
use crate::identity::{Kernel, Liveness, ProcessId, RawPid};

/// A pid of the group that no identity could be made for: none, as the kernel's listing gives every member one.
#[derive(Debug)]
pub(crate) enum NumberedMember {}

impl NumberedMember {
    pub(super) fn pid(&self) -> RawPid {
        match *self {}
    }
}

/// How a pass holds a process of the group: by what its listing told of it.
pub(super) struct Handle(Member);

impl Handle {
    pub(super) fn listed(member: Member) -> Self {
        Handle(member)
    }

    pub(super) fn pid(&self) -> RawPid {
        self.0.id.pid()
    }

    /// [`Member::system`].
    pub(super) fn system(&self) -> bool {
        self.0.system
    }

    pub(super) fn liveness(&self, pass: &Pass<'_>) -> Liveness {
        self.0.id.is_alive_with(pass.kernel)
    }

    /// The `SIGKILL` resend.
    pub(super) fn resend(&self, pass: &Pass<'_>) -> Option<MemberOutcome> {
        resend_sigkill(pass.kernel, self.0.id, pass.root)
    }

    /// Re-verifies that the pid still names the SAME process, and probes it with `kill(pid, 0)`. macOS has no handle
    /// that signal 0 goes through.
    ///
    /// **The identity check and the probe are two separate syscalls — a narrowed, not eliminated,
    /// race.** A pid recycled between the listing and this call is not "never mistakenly probed":
    /// the re-verify and the `kill(2)` below are non-atomic, so a recycle in THAT gap (not the
    /// earlier, listing-to-here gap the re-verify closes) is still possible, as it is for the session
    /// read after the probe. Neither sends a signal, so a recycled pid causes a misreport at worst.
    pub(super) fn probe(&self, pass: &Pass<'_>) -> Option<MemberOutcome> {
        use crate::identity::Resolved;
        let pid = self.pid();
        // The listing named the root's group only while the group's number is still the root's: the
        // root's check proves it. The member's identity check, after it and right before the `kill`,
        // guards the probe by the member's pid.
        if let Err(stopped) = root_check_before_send(pass.root, pid, None) {
            return stopped;
        }
        let (read, cause) = ProcessId::of_with(pass.kernel, pid);
        match read {
            Resolved::Found(live) if live == self.0.id => {}
            Resolved::Found(_) => {
                log::debug!(
                    "containment::unix::group: pid {pid} now names a different process (recycled \
                     mid-teardown) — not the listed member, so not a survivor"
                );
                return Some(MemberOutcome::Ended);
            }
            Resolved::Gone => return Some(MemberOutcome::Ended),
            // Unlike another process's identity, an unread one says nothing of who holds the pid.
            Resolved::Unknown => return Some(MemberOutcome::not_assessed(unread(pid, cause))),
        }
        let Some(target) = crate::identity::probe::signal_target(pid) else {
            // Defence in depth: a kernel-reported pid is never 0 or overflowing, so this should be
            // unreachable. Logged loudly if it ever is, and treated as unassessable rather than
            // (wrongly) cleared — the conservative direction, matching every other "should never
            // happen" branch in this module.
            log::warn!("containment::unix::group: pid {pid} is not a single-process signal target");
            return Some(MemberOutcome::not_assessed(Error::Unassessable {
                detail: "it is not a single-process signal target".to_owned(),
                source: None,
            }));
        };
        Some(probed(pass, pid, unix::Sys::Process(target)))
    }

    /// The process's group, then whether it runs.
    pub(super) fn second_look(&self, pass: &Pass<'_>) -> SecondLook {
        second_look(pass.kernel, self.0.id, pass.pgid)
    }

    /// The name that an outcome is recorded under.
    pub(super) fn name(&self, _: &Pass<'_>, _: &MemberOutcome) -> Option<MemberName> {
        Some(self.0.id.into())
    }
}

/// A cooperative signal's root is a listed member: it has no handle that signal 0 goes through.
pub(super) fn judge_root(_: &Pass<'_>, _: &dyn Root) -> RootLook {
    RootLook::AsListed
}

/// Nothing to reach: a [`NumberedMember`] does not exist.
pub(super) fn reach_numbered(
    _: &Pass<'_>,
    numbered: Vec<NumberedMember>,
    _: &mut unix::KillReach,
) -> Vec<(RawPid, Option<MemberOutcome>)> {
    numbered.into_iter().map(|never| match never {}).collect()
}

/// Never known: a number is asked for its group with its identity, in one read.
pub(super) fn number_left_group(_: &dyn Kernel, _: i32, _: RawPid) -> bool {
    false
}

/// `None`: the kernel lists the group itself, and hides no member.
pub(super) fn unlisted_refuser(_: &dyn Kernel, _: i32, _: &dyn Root) -> Option<GroupState> {
    None
}

/// Every process the kernel currently lists in process group `pgid`. An empty result means
/// the group holds nothing — not an error.
///
/// macOS: the kernel's listing of the group, then one [`group_member`](crate::identity::group_member)
/// read per pid. A pid whose holder left the group since the listing, or is gone, is no member. A pid
/// whose read failed is [`unreadable`](Listing::unreadable): it may be a live member. A failed listing
/// is [`ListingFailure::Failed`]; macOS has no refusal table.
pub(crate) fn members(kernel: &dyn Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
    use crate::identity::{Candidate, GroupRead};

    let pids = kernel.group_pids(pgid).map_err(|e| {
        failed_listing(
            format!("containment::unix::group::members: process group {pgid} could not be listed"),
            Some(Box::new(e)),
        )
    })?;
    let mut out = Listing::default();
    for pid in pids {
        debug_assert!(pid > 0, "the kernel listed pid {pid} in process group {pgid}");
        let pid = pid as RawPid;
        match crate::identity::group_member(kernel, Candidate::HolderOf(pid), pgid as RawPid) {
            GroupRead::Member { id, system } => out.members.push(Member { id, system }),
            GroupRead::Elsewhere => {
                log::debug!("containment::unix::group::members: pid {pid} is no longer in pgid {pgid}; excluding it");
            }
            GroupRead::Gone => log::debug!("containment::unix::group::members: pid {pid} is gone; excluding it"),
            GroupRead::Unknown(cause) => out.unreadable.push((pid, unread(pid, cause))),
        }
    }
    Ok(out)
}

/// [`root_place`] by the group of `root`'s pid, read with its identity in one call. Not `getpgid`, which answers
/// `ESRCH` for a zombie on macOS.
pub(super) fn root_group(kernel: &dyn Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use crate::identity::{Candidate, GroupRead};
    let pid = root.pid();
    match crate::identity::group_member(kernel, Candidate::HolderOf(pid), pgid as RawPid) {
        GroupRead::Member { id, .. } if id.is_alive_with(kernel) == Liveness::Dead => RootPlace::Exited,
        GroupRead::Member { .. } => RootPlace::Inside,
        GroupRead::Elsewhere => RootPlace::Elsewhere,
        GroupRead::Gone => RootPlace::Exited,
        GroupRead::Unknown(cause) => RootPlace::Unreadable(unread(pid, cause)),
    }
}
