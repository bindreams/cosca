//! The macOS half of a group's pass: the kernel's own listing of a group, and probes by number.

use super::*;
use crate::containment::Root;

/// Every process the kernel currently lists in process group `pgid`. An empty result means
/// the group holds nothing — not an error.
///
/// macOS: the kernel's listing of the group, then one [`group_member`](crate::identity::group_member)
/// read per pid. A pid whose holder left the group since the listing, or is gone, is no member. A pid
/// whose read failed is [`unreadable`](Listing::unreadable): it may be a live member. A failed listing
/// is [`ListingFailure::Failed`]; macOS has no refusal table.
pub(crate) fn members(kernel: &dyn crate::identity::Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
    use crate::identity::GroupRead;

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
        match crate::identity::group_member(kernel, pid, pgid as RawPid) {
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
pub(super) fn root_group(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use crate::identity::{GroupRead, Liveness};
    let pid = root.pid();
    match crate::identity::group_member(kernel, pid, pgid as RawPid) {
        GroupRead::Member { id, .. } if id.is_alive_with(kernel) == Liveness::Dead => RootPlace::Exited,
        GroupRead::Member { .. } => RootPlace::Inside,
        GroupRead::Elsewhere => RootPlace::Elsewhere,
        GroupRead::Gone => RootPlace::Exited,
        GroupRead::Unknown(cause) => RootPlace::Unreadable(unread(pid, cause)),
    }
}
