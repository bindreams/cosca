//! Process-group membership, and turning a signal-and-verify pass into a checkable list.
//!
//! `killpg` cannot answer "is the group down?" On both Unix platforms its return value
//! reports only whether *at least one* member took the signal, never who it skipped: Linux
//! returns 0 as soon as one `group_send_sig_info` succeeds (`kernel/signal.c`,
//! `__kill_pgrp_info`), and xnu returns `nfound > 0 ? 0 : (posix ? EPERM : ESRCH)`
//! (`bsd/kern/kern_sig.c`, `killpg1`). So a group holding one member we may signal and one we
//! may not reports plain success while the second keeps running — measured on both
//! (this file's Background in the plan). Darwin's undocumented third `kill` argument does not
//! help: it only chooses which errno labels `nfound == 0`, returning `ESRCH` for a live
//! unsignalable group exactly as it does for an all-zombie one (measured, macOS 26.5.2).
//!
//! So the group's actual membership decides (see `converge` below), and this module owns the
//! listing: `proc_listpids(PROC_PGRP_ONLY)` on macOS, `/proc` on Linux.

use nix::sys::signal::Signal;

use crate::containment::{check_number, Root};
use crate::error::Error;
use crate::identity::{ProcessId, RawPid};

/// One process-group member as the listing found it, carrying the identity (built from the
/// same record that named the pid) needed to re-verify later that a check still lands on the
/// SAME process (`converge`, below) rather than a zombie or a pid recycled onto someone else.
///
/// `system`: xnu's own `P_SYSTEM` flag (`identity::PROC_FLAG_SYSTEM`), from the same record as the
/// member's key and group. Always `false` on Linux and other Unix: their listings carry no
/// equivalent flag, and `killpg`'s own kernel-side exclusion this crate must mirror (see
/// `excluded_from_sigkill_resend`) is specifically xnu's `killpg1` behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) id: ProcessId,
    pub(crate) system: bool,
}

/// Why a process group could not be listed.
#[derive(Debug)]
pub(crate) enum ListingFailure {
    /// The listing can never work here: a [`Refusal`](crate::identity::Refusal) of `openat2`, or of the
    /// `pidfd_open` of a member ([`refused_error`]). The caller answers with an [`Error::Unsupported`] of
    /// it, not with an unassessable group.
    #[cfg_attr(target_os = "macos", allow(dead_code, reason = "only Linux's listing is refused"))]
    Unsupported(RefusedListing),
    /// The listing failed this time, or nothing can be said of the group; the failure says why.
    Failed(std::io::Error),
}

/// A refused listing, as the fields of the [`Error::Unsupported`] its caller answers with.
#[derive(Debug)]
#[cfg_attr(target_os = "macos", allow(dead_code, reason = "only Linux's listing is refused"))]
pub(crate) struct RefusedListing {
    pub(crate) op: String,
    pub(crate) platform: &'static str,
    /// The requirement the refusal names.
    pub(crate) detail: String,
    pub(crate) source: Option<std::sync::Arc<Error>>,
}

/// The refused listing of process group `pgid` that `refusal` ended, met at `pid` when it was a member's.
#[cfg(target_os = "linux")]
fn refused_error(refusal: &crate::identity::Refusal, pgid: i32, pid: Option<RawPid>) -> RefusedListing {
    let at = pid.map_or(String::new(), |pid| format!(" at pid {pid}"));
    RefusedListing {
        op: format!("listing process group {pgid}{at}"),
        platform: "linux",
        detail: refusal.requirement().to_owned(),
        source: Some(std::sync::Arc::new(refusal.cause())),
    }
}

/// A process group's listing: the members it found, and the pids it listed whose read failed, each with
/// the error that says why.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) members: Vec<Member>,
    /// Pids of the group that no identity could be made for, each with the error that says why: `/proc` hides the
    /// `stat` that holds it before Linux 6.9, or no descriptor was free. [`converge`] reaches each by its number.
    #[cfg(target_os = "linux")]
    pub(crate) numbered: Vec<(RawPid, Error)>,
    /// On Linux, pids whose group could not be asked: ones already seen in this group, and ones whose `stat` read failed
    /// without being refused.
    pub(crate) unreadable: Vec<(RawPid, Error)>,
}

/// Every process the kernel currently lists in process group `pgid`. An empty result means
/// the group holds nothing — not an error.
///
/// macOS: the kernel's listing of the group, then one [`group_member`](crate::identity::group_member)
/// read per pid. A pid whose holder left the group since the listing, or is gone, is no member. A pid
/// whose read failed is [`unreadable`](Listing::unreadable): it may be a live member. A failed listing
/// is [`ListingFailure::Failed`]; macOS has no refusal table.
#[cfg(target_os = "macos")]
pub(crate) fn members(kernel: &dyn crate::identity::Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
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

/// The error of `pid`, whose read failed for `cause`.
fn unread(pid: RawPid, cause: crate::identity::UnknownCause) -> Error {
    cause
        .into_error(&format!("pid {pid}"))
        .unwrap_or_else(|| Error::Unassessable {
            detail: format!("pid {pid} could not be read"),
            source: None,
        })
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
#[cfg(target_os = "linux")]
pub(crate) fn members(kernel: &dyn crate::identity::Kernel, pgid: i32) -> Result<Listing, ListingFailure> {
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
#[cfg(target_os = "linux")]
fn list_by_number(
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
#[cfg(target_os = "linux")]
fn number_in_group(kernel: &dyn crate::identity::Kernel, pgid: i32, pid: RawPid) -> Option<bool> {
    let target = crate::identity::probe::signal_target(pid).and_then(rustix::process::Pid::from_raw);
    debug_assert!(target.is_some(), "/proc listed pid {pid}");
    match kernel.process_group(target?) {
        Ok(group) => Some(group == pgid),
        Err(rustix::io::Errno::SRCH) => Some(false),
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

/// Wraps a refusal as [`ListingFailure::Unsupported`]. Not logged here: the listing's error is its
/// caller's answer, as a [`ListingFailure::Failed`] is, and a drop, which has no caller to answer, logs
/// it in its one teardown warn.
#[cfg(target_os = "linux")]
fn refused_listing(pgid: i32, pid: Option<RawPid>, refusal: &crate::identity::Refusal) -> ListingFailure {
    ListingFailure::Unsupported(refused_error(refusal, pgid, pid))
}

fn failed_listing(message: String, cause: Option<Box<dyn std::error::Error + Send + Sync>>) -> ListingFailure {
    ListingFailure::Failed(listing_error(message, cause))
}

/// A listing error that says `message` and keeps `cause`, the failed call's errno, as its
/// [`source`](std::error::Error::source).
fn listing_error(message: String, cause: Option<Box<dyn std::error::Error + Send + Sync>>) -> std::io::Error {
    #[derive(Debug)]
    struct Listing {
        message: String,
        cause: Option<Box<dyn std::error::Error + Send + Sync>>,
    }
    impl std::fmt::Display for Listing {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }
    impl std::error::Error for Listing {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.cause.as_deref().map(|cause| cause as _)
        }
    }
    std::io::Error::other(Listing { message, cause })
}

/// What a process group looked like after one signal-and-classify pass.
#[derive(Debug)]
pub(crate) enum GroupState {
    /// Nothing listed is both running (under the identity the listing saw) and beyond our
    /// reach.
    Cleared,
    /// These pids were listed, confirmed `Liveness::Alive` under the SAME identity the
    /// listing saw, and were not reached — the tree is still up. `SIGKILL` delivered
    /// successfully is not itself proof of death (a member wedged in uninterruptible sleep on
    /// a hung mount can accept `SIGKILL` and still not have exited yet) — this is an inherent
    /// limitation of any `kill(2)`-based mechanism, present before this fix and after it;
    /// closing it needs a bounded wait with a caller-supplied timeout, a distinct API-shape
    /// addition. `unassessable` carries any OTHER member whose state could not be determined
    /// at all — never silently dropped just because a confirmed refuser already settles the
    /// overall verdict; a caller reading the error should learn the group's true state may be
    /// WORSE than `refused` alone says, not just that one member refused.
    Refused {
        refused: Vec<(RawPid, Error)>,
        unassessable: Vec<(RawPid, Error)>,
    },
    /// Listed members' liveness could not be assessed at all, and no member is a confirmed refuser:
    /// nothing can be said about whether the group is down. Each member is held with the error that
    /// left it unassessed.
    Unassessed { members: Vec<(RawPid, Error)> },
    /// Linux: the group's send was not taken and the listing shows nobody, and the group refuses signal 0 with `errno`.
    /// So it has a member that refuses signals and that `/proc` hides ([`unlisted_refuser`]).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux asks an unlisted group")
    )]
    HiddenRefuser { errno: nix::errno::Errno },
    /// Linux: the group's send was not taken and the listing shows nobody, and signal 0 did not tell whether that is so
    /// ([`unlisted_refuser`]), for the reason `why` and its `cause`.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux asks an unlisted group")
    )]
    Unasked {
        why: String,
        cause: Option<std::sync::Arc<Error>>,
    },
    /// The group's membership could not be listed: nothing can be said about whether the group is down.
    Unlistable { detail: String, source: ListingFailure },
}

/// Whether a live-confirmed member was actually reached by the signal/probe. A THIRD
/// answer, `Unknown`, is threaded all the way from the deepest primitive up through
/// `classify_member`: collapsing "could not assess" into a binary `bool` at the boundary
/// where the distinction matters most (inside `converge`'s `reached` closure) would silently
/// re-narrow the `Liveness::Unknown` handling `classify_member` otherwise protects.
#[derive(Debug)]
enum Reached {
    /// Not a survivor: already gone, in the caller's session after a `SIGCONT` that went to it
    /// ([`probe_member`]), or not in the group any more, which the root's check shows empty.
    Yes,
    /// The `SIGKILL` resend was delivered to it, or found its exit begun: it is not a survivor, and the
    /// kill's wait goes on to wait for its exit.
    Killed,
    /// A confirmed refusal, with the error the signal or probe answered.
    No(Error),
    /// Could not be assessed, with the error that says why.
    Unknown(Error),
}

/// What a group's send reached, and this process's session through that send.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Delivery {
    pub(crate) reach: super::Reach,
    /// Read for a `SIGCONT` alone, before and after the send ([`session_kept`]); `None` for any other signal, and
    /// where the two reads differ.
    pub(crate) session: Option<nix::unistd::Pid>,
}

impl Delivery {
    /// Whether the send to group `pgid` went to `pid`: every member when the group took it, its leader alone when
    /// only the leader did.
    fn went_to(self, pgid: i32, pid: RawPid) -> bool {
        match self.reach {
            super::Reach::Group => true,
            super::Reach::LeaderAlone => i32::try_from(pid) == Ok(pgid),
            super::Reach::Nobody => false,
        }
    }
}

/// `before`, this process's session read before the group's sends of `signal`, where a read after them still finds it;
/// `None` where it changed. A process never returns to a session it left, so two equal reads show that every send
/// between them went out from that session, whatever another thread's `setsid` did.
pub(crate) fn session_kept(before: Option<nix::unistd::Pid>, signal: Signal) -> Option<nix::unistd::Pid> {
    let after = caller_session(signal);
    if after != before {
        log::debug!(
            "containment::unix::group: this process's session changed during the group's {signal} (from {before:?} \
             to {after:?}), so no member counts as reached by its session"
        );
        return None;
    }
    before
}

/// This process's session, for the send of `signal`: read for a `SIGCONT` alone, which the kernel lets through within
/// a session.
pub(crate) fn caller_session(signal: Signal) -> Option<nix::unistd::Pid> {
    if signal != Signal::SIGCONT {
        return None;
    }
    match nix::unistd::getsid(None) {
        Ok(session) => Some(session),
        Err(e) => {
            // `getsid(0)` names the caller itself, which always has a session.
            debug_assert!(false, "getsid(0) failed: {e}");
            log::warn!(
                "containment::unix::group: this process's session could not be read, so no member counts as \
                 reached by its session: {report}",
                report = crate::error::Report(&e)
            );
            None
        }
    }
}

/// One listed member's fate, decided from its already-read `Liveness` plus (whenever an
/// attempt could still teach us something) whether the real check reached it. Pure — a unit
/// test drives all `Liveness`/`Reached` combinations directly, without needing a real OS
/// condition for `Unknown` (which normally needs a permission-denying host like `hidepid`).
/// `reached` is called for `Liveness::Alive` OR `Liveness::Unknown` — NOT only `Alive`.
/// Gating the attempt on `Alive` alone is guard-then-do backwards for an operation that is
/// idempotent and self-reporting: `SIGKILL`/a probe answers the permission question directly
/// and authoritatively, so gating the ATTEMPT on a separate LIVENESS QUERY that can itself be
/// denied — e.g. under App Sandbox / a hardened runtime, where `is_alive`'s own fallback can
/// legitimately answer `Unknown` for a foreign-uid member — needlessly turns a recoverable
/// teardown into `Error::Unassessable` without ever trying the one call that would have
/// answered the real question. Only a POSITIVE `Liveness::Dead` skips the attempt entirely
/// — there is nothing left to prove for a zombie, a departed pid, or a pid recycled onto an
/// unrelated process, however a signal/probe of the raw pid might answer.
#[derive(Debug)]
enum MemberOutcome {
    NotASurvivor,
    Survivor(RawPid, Error),
    Unassessable(RawPid, Error),
}

fn classify_member(
    pid: RawPid,
    liveness: crate::identity::Liveness,
    reached: impl FnOnce() -> Reached,
) -> MemberOutcome {
    match liveness {
        crate::identity::Liveness::Dead => MemberOutcome::NotASurvivor,
        crate::identity::Liveness::Alive | crate::identity::Liveness::Unknown => match reached() {
            Reached::Yes | Reached::Killed => MemberOutcome::NotASurvivor,
            Reached::No(cause) => MemberOutcome::Survivor(pid, cause),
            Reached::Unknown(cause) => MemberOutcome::Unassessable(pid, cause),
        },
    }
}

/// Re-verify `id` is still the SAME identity, probe it with `kill(pid, 0)`, and classify the
/// answer for the `signal` that was sent. The probe sends no signal, which
/// [`OsProcess::signal`](crate::os_process::OsProcess::signal) cannot express, so it is not sent
/// through an opened handle as the `SIGKILL` resend is ([`resend_sigkill`]).
///
/// `EPERM` and only `EPERM` classifies as a confirmed refusal; every other unexpected errno is
/// `Unknown`, not `No` — conservative, and consistent with every other "not EPERM/ESRCH"
/// disposition in this module.
///
/// **`SIGCONT`.** The kernel takes one from any process of the target's session, whoever owns it, and
/// gives signal 0 no such exception. So where the group's `SIGCONT` went to `pid` ([`Delivery`]), the
/// `EPERM` of a member of the caller's session is no refusal. A security module
/// (Landlock's signal scope, SELinux) can refuse part of a group's `SIGCONT` within a session, and the
/// kernel then still answers the send with success; such a member is not reported. A send the kernel
/// refused for the whole group went to no member, and each is judged by its probe.
///
/// In a pid namespace `getsid` answers `0` for a session led from outside it, whichever session that
/// is. So a `0` shows no member to be in the caller's session, and the refusal stands, also for a
/// member that shares such a session with the caller.
///
/// **The identity check and the probe are two separate syscalls — a narrowed, not eliminated,
/// race.** A pid recycled between the listing and this call is not "never mistakenly probed":
/// the re-verify and the `kill(2)` below are non-atomic, so a recycle in THAT gap (not the
/// earlier, listing-to-here gap the re-verify closes) is still possible, as it is for the session
/// read after the probe. Neither sends a signal, so a recycled pid causes a misreport at worst.
fn probe_member(
    kernel: &dyn crate::identity::Kernel,
    pid: RawPid,
    id: crate::identity::ProcessId,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&dyn Root>,
) -> Reached {
    // The listing named the root's group only while the group's number is still the root's: the
    // root's check proves it. The member's identity check, after it and right before the `kill`,
    // guards the probe by the member's pid.
    if let Err(reached) = root_check_before_send(root, pid, None) {
        return reached;
    }
    match crate::identity::ProcessId::of_with(kernel, pid).0 {
        crate::identity::Resolved::Found(live) if live == id => {}
        // Gone — nothing to refuse.
        crate::identity::Resolved::Found(_) => {
            log::debug!(
                "containment::unix::group: pid {pid} now names a different process (recycled \
                 mid-teardown) — not the listed member, so not a survivor"
            );
            return Reached::Yes;
        }
        crate::identity::Resolved::Gone => return Reached::Yes,
        // `Resolved::Unknown` must NOT be treated like `Resolved::Found(_)`'s recycle case
        // above, even though both look like "a pid that no longer names the expected
        // process": `Resolved::Found(_)` is safe BECAUSE identity was resolved and compared
        // (we KNOW it's a different, and therefore not-our-business, process).
        // `Resolved::Unknown` means the re-verify could not be performed AT ALL. Conservative
        // bail: an unverifiable identity is never probed by its bare pid.
        crate::identity::Resolved::Unknown => {
            log::warn!(
                "containment::unix::group: pid {pid} could not be re-verified (access denied?) \
                 — treated as unassessable, not probed"
            );
            return Reached::Unknown(Error::Unassessable {
                detail: "its identity could not be re-verified (access denied?), so it was not probed".to_owned(),
                source: None,
            });
        }
    }
    let Some(target) = crate::identity::probe::signal_target(pid) else {
        // Defence in depth: a kernel-reported pid is never 0 or overflowing, so this should be
        // unreachable. Logged loudly if it ever is, and treated as unassessable rather than
        // (wrongly) cleared — the conservative direction, matching every other "should never
        // happen" branch in this module.
        log::warn!("containment::unix::group: pid {pid} is not a single-process signal target");
        return Reached::Unknown(Error::Unassessable {
            detail: "it is not a single-process signal target".to_owned(),
            source: None,
        });
    };
    probed(pid, super::Sys::Process(target), pgid, signal, delivery)
}

/// What signal 0 to the member `pid` by `sys` says of it, for the `signal` that was sent to group `pgid`.
fn probed(pid: RawPid, sys: super::Sys<'_>, pgid: i32, signal: Signal, delivery: Delivery) -> Reached {
    match super::probe_signal(super::Target::Member(pid), sys) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Reached::Yes,
        Err(e @ nix::errno::Errno::EPERM) => {
            if signal == Signal::SIGCONT && took_sigcont(pid, pgid, delivery) {
                return Reached::Yes;
            }
            // The expected, common case for a genuine refuser — logged at debug (not warn),
            // but logged: every other "member did not clear" branch in this module records
            // its cause, and this is the one that produces the primary, expected outcome of
            // the whole feature (a confirmed refusal), so it should be no less traceable.
            log::debug!("containment::unix::group: kill({pid}, 0) refused: EPERM");
            Reached::No(Error::Io(e.into()))
        }
        Err(e) => {
            // Neither EPERM nor ESRCH: genuinely anomalous. Not evidence of a refusal, and
            // not evidence the tree came down either — the conservative "we don't know"
            // answer, not a guess in either direction.
            log::warn!(
                "containment::unix::group: kill({pid}, 0) answered {report}, neither EPERM nor ESRCH",
                report = crate::error::Report(&e)
            );
            Reached::Unknown(Error::Io(e.into()))
        }
    }
}

/// Whether the group `pgid`'s `SIGCONT` reached `pid`, whose signal 0 was refused: the send went to it, and it is in
/// the session the caller kept through the send.
fn took_sigcont(pid: RawPid, pgid: i32, delivery: Delivery) -> bool {
    if !delivery.went_to(pgid, pid) {
        log::debug!(
            "containment::unix::group: kill({pid}, 0) refused: EPERM, and the group's SIGCONT did not go to it \
             ({reach:?}), so the refusal stands",
            reach = delivery.reach
        );
        return false;
    }
    let Some(own) = delivery.session else {
        return false;
    };
    // `own` was this process's session from before the send to after it. No process joins a session, so one in it now
    // was in it at the send; one that entered the group since counts as reached, as signal 0 counts it for every other
    // signal.
    match super::member_session(pid as libc::pid_t) {
        Ok(session) if session.as_raw() == 0 => {
            log::debug!(
                "containment::unix::group: pid {pid}'s session is led from outside this pid namespace, so it cannot \
                 be compared with this process's, and the refusal stands"
            );
            false
        }
        Ok(session) if session == own => {
            log::debug!(
                "containment::unix::group: kill({pid}, 0) refused: EPERM, but pid {pid} is in this process's \
                 session, so the SIGCONT reached it"
            );
            true
        }
        Ok(_) => false,
        Err(nix::errno::Errno::ESRCH) => {
            log::debug!("containment::unix::group: getsid({pid}) answered ESRCH: it is gone, so not a survivor");
            true
        }
        Err(e) => {
            log::debug!(
                "containment::unix::group: getsid({pid}) failed, so the refusal stands: {report}",
                report = crate::error::Report(&e)
            );
            false
        }
    }
}

/// The root's check before the resend of `signal` (`None`: the probe) to the listed `pid`
/// ([`check_number`]). `Err` is the member's answer when nothing may go out: a group with no
/// member left holds no listed process, so that process is not a survivor; any other failed check
/// leaves it unassessable.
fn root_check_before_send(root: Option<&dyn Root>, pid: RawPid, signal: Option<Signal>) -> Result<(), Reached> {
    let send = signal.map_or_else(|| "probed".to_owned(), |signal| format!("resent {signal}"));
    match check_number(root) {
        Ok(()) => Ok(()),
        Err(why @ crate::containment::NotItsGroup::Empty) => {
            log::debug!(
                "containment::unix::group: {why}, so pid {pid} is in another group, and is not {send}",
                why = crate::error::Report(&why)
            );
            Err(Reached::Yes)
        }
        Err(why) => {
            log::warn!(
                "containment::unix::group: {why}, so pid {pid} is not {send}; it is unassessable",
                why = crate::error::Report(&why)
            );
            Err(Reached::Unknown(Error::Unassessable {
                detail: format!("{why}, so it is not {send}"),
                source: why.cause(),
            }))
        }
    }
}

/// The `SIGKILL` resend to a listed member, through the handle
/// [`open_with`](crate::os_process::open_with) opens for its identity and its
/// [`signal`](crate::os_process::OsProcess::signal): the handle names the SAME process the open
/// just confirmed, even if the pid number is reused by something else in between. Linux: a
/// pidfd; macOS: an audit token, which the kernel checks against the process's `p_idversion`.
///
/// The open's answers map to a [`Reached`] as follows:
///
/// - `Ok(None)` (already gone) is `Reached::Yes`. That includes a reaped process-group leader
///   (`pidfd_open` `EINVAL`/`ENOENT`, which a `Pidfs` id takes as lost and a `Ticks` id settles by
///   `id.exists()` saying `Gone`) and a ptraced zombie thread, and a macOS pid that names another
///   process.
/// - A send that found the member's exit begun or finished, and the member not reaped
///   ([`Sent::Exited`](crate::signal::Sent::Exited)), is `Reached::Killed`; one that found it gone,
///   `Reached::Yes`; any other `EPERM`, `Reached::No`.
/// - `Error::NotThreadGroupLeader` is `Reached::Unknown`, with no fallback. The kernel did answer:
///   this pid is a live thread, not a process. `kill(2)` on a tid signals the whole thread group
///   that owns it, which is not the member that was listed.
/// - `Error::Unsupported` (`pidfd_open` refused), `Error::Io` (a transient `pidfd_open` failure,
///   or a `poll` failure) and `Error::Unassessable` (identity denied, or the pid overflows the
///   pidfd interface) are `Reached::Unknown`, with no fallback to `kill(2)`: the member's identity
///   is told through the handle, so without one nothing proves that its pid still names the
///   listed member, and a bare pid is never signalled on a guess.
///
/// Never signals when `id.exists()` answers `Unknown` in the open: `pidfd_open` binds to whatever
/// holds the pid number now, so a recycled pid would be hit. The member is left unsignalled and
/// reported `Unassessable` (`hidepid` hosts, `Ticks` ids before 6.9).
fn resend_sigkill(
    kernel: &dyn crate::identity::Kernel,
    id: crate::identity::ProcessId,
    root: Option<&dyn Root>,
) -> Reached {
    match crate::os_process::open_with(kernel, id).map_err(crate::os_process::OpenFailure::into_open_error) {
        Ok(None) => Reached::Yes, // already gone
        Ok(Some(os)) => resend_through(&*os, id.pid(), root),
        Err(e @ Error::NotThreadGroupLeader { .. }) => {
            log::warn!(
                "containment::unix::group: pid {} is a live thread, not a thread-group leader, so it \
                 is not signalled: {report}",
                id.pid(),
                report = crate::error::Report(&e)
            );
            Reached::Unknown(e)
        }
        // `Error::Unassessable`, or a variant added later: a statement about the PID itself, which
        // no kill(2) fallback resolves. Conservative, not a guess.
        Err(e) => {
            log::warn!(
                "containment::unix::group: pid {} could not be opened by identity: {report}",
                id.pid(),
                report = crate::error::Report(&e)
            );
            Reached::Unknown(e)
        }
    }
}

/// The `SIGKILL` resend to the member `pid` through its handle `os`, right after the root's check.
fn resend_through(os: &dyn crate::os_process::OsProcess, pid: RawPid, root: Option<&dyn Root>) -> Reached {
    match root_check_before_send(root, pid, Some(Signal::SIGKILL)) {
        Err(reached) => reached,
        Ok(()) => resent(pid, os.signal(crate::signal::Sig::Kill)),
    }
}

/// Whether the process `pid` that `pidfd` holds runs, as the pidfd polls. A poll that fails cannot say.
#[cfg(target_os = "linux")]
fn pidfd_liveness(pid: RawPid, pidfd: std::os::fd::BorrowedFd<'_>) -> crate::identity::Liveness {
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
#[cfg(target_os = "linux")]
fn second_look_through(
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
#[cfg(target_os = "linux")]
fn probe_root(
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
        probed(pid, super::Sys::Pidfd(fd, 0), pgid, signal, delivery)
    });
    if matches!(outcome, MemberOutcome::Unassessable(..)) && outside() {
        return MemberOutcome::NotASurvivor;
    }
    reconfirm_survivor(outcome, || second_look_through(kernel, pgid, pid, fd))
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
#[cfg(target_os = "linux")]
fn unlisted_refuser(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> Option<GroupState> {
    use crate::containment::NotItsGroup;
    use nix::errno::Errno;
    if number_in_group(kernel, pgid, root.pid()) != Some(false) {
        return None;
    }
    match super::send_to_group(pgid, None, Some(root)) {
        Ok(Ok(()) | Err(Errno::ESRCH)) | Err(NotItsGroup::Empty) => None,
        Ok(Err(errno @ (Errno::EPERM | Errno::EACCES))) => Some(GroupState::HiddenRefuser { errno }),
        Ok(Err(e)) => Some(GroupState::Unasked {
            why: "signal 0 to it failed".to_owned(),
            cause: Some(Error::io_cause(e.into())),
        }),
        // Exempt from the check before a send by number: signal 0 delivers nothing, so it cannot harm a stranger.
        Err(why) => match super::probe_signal(super::Target::Group, super::Sys::Group(pgid)) {
            Err(Errno::ESRCH) => None,
            Ok(()) | Err(_) => Some(GroupState::Unasked {
                why: why.to_string(),
                cause: why.cause(),
            }),
        },
    }
}

/// The pass over one [`numbered`](Listing::numbered) member of group `pgid`: opened by its number
/// ([`open_in_group`](crate::os_process::open_in_group)), then looked at, sent the kill or probed, and looked at again
/// through that one pidfd. A delivered `SIGKILL` adds it to `killed`: by the identity its pidfd tells, or, where that
/// tells none (before Linux 6.9, or its inode cannot be read), by its number in the group.
///
/// A member that is gone or in another group by the open is no survivor. One that cannot be opened, or whose group
/// is refused, was in the group when it was listed: unassessable, and sent nothing.
#[cfg(target_os = "linux")]
fn reach_by_number(
    kernel: &dyn crate::identity::Kernel,
    pid: RawPid,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&dyn Root>,
    killed: &mut super::KillReach,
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
                Ok(()) => probed(pid, super::Sys::Pidfd(pidfd, 0), pgid, signal, delivery),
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

/// What `sent`, the answer of the `SIGKILL` resend to `pid` through a handle, says of it.
fn resent(pid: RawPid, sent: Result<crate::signal::Sent, Error>) -> Reached {
    use crate::containment::treewalk::KillOutcome;
    match KillOutcome::of(sent) {
        KillOutcome::Terminated | KillOutcome::Exited => Reached::Killed,
        // Reaped before the send, or its pid names another process.
        KillOutcome::AlreadyGone => Reached::Yes,
        KillOutcome::Refused(refused) if crate::containment::root::is_refusal(&refused) => {
            log::debug!("containment::unix::group: SIGKILL to pid {pid} refused: EPERM");
            Reached::No(refused)
        }
        KillOutcome::NotOpened(e) | KillOutcome::Refused(e) => {
            log::warn!(
                "containment::unix::group: SIGKILL to pid {pid} answered {report}, neither EPERM nor ESRCH",
                report = crate::error::Report(&e)
            );
            Reached::Unknown(e)
        }
    }
}

/// Where the root of a `SIGKILL` to a group is after the group's send.
enum RootPlace {
    /// Not seen to have exited, and in the group.
    Inside,
    /// In another group.
    Elsewhere,
    Exited,
    /// Its group could not be read, or not be proved to be the root's, for this cause.
    Unreadable(Error),
}

/// Where `root` is, for a kill of group `pgid`. A root whose exit was seen is not read.
fn root_place(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use crate::signal::RootState;
    if root.exit_seen() {
        return RootPlace::Exited;
    }
    match root.state() {
        RootState::Reaped | RootState::Unpinned => RootPlace::Exited,
        RootState::Unreaped | RootState::Unknown(_) => root_group(kernel, pgid, root),
    }
}

/// [`root_place`] by the group of `root`'s pid, which named the root if signal 0 through its pidfd finds it
/// unreaped after the read. `EPERM` finds it too: the kernel looks up the process before it checks the permission.
#[cfg(target_os = "linux")]
fn root_group(_: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use nix::errno::Errno;
    let pid = root.pid();
    let group = match nix::unistd::getpgid(Some(nix::unistd::Pid::from_raw(pid as i32))) {
        Ok(group) => group.as_raw(),
        Err(Errno::ESRCH) => return RootPlace::Exited,
        Err(e) => return RootPlace::Unreadable(Error::Io(e.into())),
    };
    let Some(pidfd) = root.pidfd() else {
        return RootPlace::Unreadable(Error::Unassessable {
            detail: "it has no pidfd to prove its process group by".to_owned(),
            source: None,
        });
    };
    match super::probe_signal(super::Target::Leader, super::Sys::Pidfd(pidfd.fd, 0)) {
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

/// [`root_place`] by the group of `root`'s pid, read with its identity in one call. Not `getpgid`, which answers
/// `ESRCH` for a zombie on macOS.
#[cfg(target_os = "macos")]
fn root_group(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root) -> RootPlace {
    use crate::identity::{Candidate, GroupRead, Liveness};
    let pid = root.pid();
    match crate::identity::group_member(kernel, Candidate::HolderOf(pid), pgid as RawPid) {
        GroupRead::Member { id, .. } if id.is_alive_with(kernel) == Liveness::Dead => RootPlace::Exited,
        GroupRead::Member { .. } => RootPlace::Inside,
        GroupRead::Elsewhere => RootPlace::Elsewhere,
        GroupRead::Gone => RootPlace::Exited,
        GroupRead::Unknown(cause) => RootPlace::Unreadable(unread(pid, cause)),
    }
}

/// Settles the root of a `SIGKILL` to group `pgid` into `killed`, by the handle that holds it and never by the
/// group's listing, which can fail, or leave the root out (`hidepid`). Its place is read once, after the group's
/// send. One still in the group is sent the one resend every member gets, and that send's answer says whether the
/// kill reached it. One that has exited was reached. One in another group is outside the tree: not reached, and
/// sent nothing. A root already reached is not read again.
fn settle_root(kernel: &dyn crate::identity::Kernel, pgid: i32, root: &dyn Root, killed: &mut super::KillReach) {
    use super::RootReach;
    if killed.root == RootReach::Reached {
        return;
    }
    let pid = root.pid();
    let reached = match root_place(kernel, pgid, root) {
        RootPlace::Inside => resent(pid, crate::containment::root::kill_root(root, false)),
        RootPlace::Exited => Reached::Yes,
        RootPlace::Unreadable(cause) => Reached::Unknown(cause),
        RootPlace::Elsewhere => {
            log::debug!("containment::unix::group: the root (pid {pid}) is not in pgid {pgid}; it is sent nothing");
            return;
        }
    };
    let (reach, left) = match reached {
        Reached::Yes | Reached::Killed => (RootReach::Reached, None),
        Reached::No(cause) => (
            RootReach::NotReached,
            Some(Error::of_member(pid, "refused the signal", cause, false)),
        ),
        Reached::Unknown(cause) => (
            RootReach::Unknown,
            Some(Error::of_member(pid, "could not be assessed", cause, true)),
        ),
    };
    killed.found_root(reach, left);
}

/// What the second look at a named refuser found.
#[derive(Debug)]
enum SecondLook {
    /// Still in the group under its listed identity; whether it runs.
    Member(crate::identity::Liveness),
    /// Not in the group: in another group or session, gone, or its pid holds another process.
    Outside,
    /// The group read failed; whether it runs.
    Unread(crate::identity::Liveness),
}

/// The second look at the member listed as `id` in group `pgid`: its group, then whether it runs. On Linux a member
/// whose `stat` cannot be read is asked for its group by its number.
fn second_look(kernel: &dyn crate::identity::Kernel, id: ProcessId, pgid: i32) -> SecondLook {
    use crate::identity::{Candidate, GroupRead};
    let pid = id.pid();
    match crate::identity::group_member(kernel, Candidate::Process(id), pgid as RawPid) {
        GroupRead::Member { .. } => SecondLook::Member(id.is_alive_with(kernel)),
        GroupRead::Elsewhere | GroupRead::Gone => SecondLook::Outside,
        GroupRead::Unknown(cause) => {
            let why = cause.into_error(&format!("pid {pid}"));
            log::debug!(
                "containment::unix::group: the group of pid {pid} (pgid {pgid}) could not be read again: {why}",
                why = why.as_ref().map_or_else(
                    || "no cause known".to_owned(),
                    |why| crate::error::Report(why).to_string()
                )
            );
            #[cfg(target_os = "linux")]
            if number_in_group(kernel, pgid, pid) == Some(false) {
                return SecondLook::Outside;
            }
            SecondLook::Unread(id.is_alive_with(kernel))
        }
    }
}

/// "Ask forgiveness, one more time": re-confirm a `Survivor` verdict with a SECOND look before it is
/// finalized, at the member's group and then at whether it runs ([`second_look`]). The FIRST `Liveness`
/// check (fed into `classify_member`, before the signal/probe ran at all) can go stale in the gap before
/// the signal/probe actually ran: a foreign-uid member that was alive at that check and exits to a zombie
/// microseconds later still answers `EPERM` (measured — a foreign-uid zombie answers identically to a
/// foreign-uid live refuser), so without this re-check a member that finished dying mid-teardown would
/// be misreported as a survivor. A member that has left the group is outside the tree, and is no
/// survivor either. Only `Survivor` is re-checked — `NotASurvivor`/`Unassessable` need no second look,
/// since neither claims a definite, still-running refuser.
///
/// The group is read after the probe's session read. A group lies inside one session, so a member still
/// in it then was in the group's session at that read.
///
/// **`Liveness::Unknown` and an unread group keep `Survivor`:** a failed read does not outweigh the
/// `EPERM` the kernel answered first-hand. A definite `Dead` still downgrades, the group read or not.
fn reconfirm_survivor(outcome: MemberOutcome, recheck: impl FnOnce() -> SecondLook) -> MemberOutcome {
    use crate::identity::Liveness;
    let MemberOutcome::Survivor(pid, cause) = outcome else {
        return outcome;
    };
    match recheck() {
        SecondLook::Member(Liveness::Dead) | SecondLook::Unread(Liveness::Dead) => {
            log::debug!(
                "containment::unix::group: pid {pid} answered EPERM but has since gone (exited \
                 mid-teardown); downgraded from a confirmed refusal to not-a-survivor"
            );
            MemberOutcome::NotASurvivor
        }
        SecondLook::Outside => {
            log::debug!(
                "containment::unix::group: pid {pid} answered EPERM but is not in the group any more, so it \
                 is outside the tree; downgraded from a confirmed refusal to not-a-survivor"
            );
            MemberOutcome::NotASurvivor
        }
        SecondLook::Member(Liveness::Alive | Liveness::Unknown) => MemberOutcome::Survivor(pid, cause),
        SecondLook::Unread(Liveness::Alive | Liveness::Unknown) => {
            log::debug!(
                "containment::unix::group: pid {pid} answered EPERM and its group could not be read again; the \
                 refusal stands"
            );
            MemberOutcome::Survivor(pid, cause)
        }
    }
}

/// List `pgid` once, classify every member, and decide the group's verdict. See this task's
/// design note above for why there is exactly one listing pass, and why `SIGKILL` resends the
/// real signal while every other signal (a cooperative stop of the caller's choice) only probes. Runs
/// the loop to completion — a member classified `Unassessable` does NOT short-circuit the pass:
/// on the `SIGKILL` path `converge` is the delivery mechanism itself, so cutting the loop
/// short would silently skip signalling every member listed after it. `decide` (below) is
/// what turns the fully-accumulated result into one verdict.
///
/// A pid excluded from the `SIGKILL` resend (see `excluded_from_sigkill_resend`, just below)
/// classifies `Unassessable`, NOT `Cleared`: it was never actually reached, so folding it into
/// "not a survivor" would manufacture the same false-`Ok` #61 exists to eliminate, just for
/// this pid specifically.
///
/// **The group's number, and each resend.** The listing names members by `pgid`, a number that
/// stays the root's group only while the group has a member: on Linux 6.9+ the root's pidfd shows
/// that exactly, and elsewhere the root's state stands in for it (unreaped). Each `SIGKILL` resend
/// and each probe checks the root ([`check_number`]) first. A `SIGKILL` resend opens the
/// member by its identity before that check (see `containment::unix`'s module doc); a member that cannot be opened
/// is unassessable and not signalled. A
/// probe checks the root, then the member's identity right before the probe. A member
/// whose root check fails is unassessable and not signalled; on
/// 6.9+, once the group has no member left, it is in another group that took the number, and is not
/// a survivor. A change between a check and the send is not seen: the window `Child::kill_tree`
/// documents.
///
/// A [`numbered`](Listing::numbered) member is reached after the others, by its number ([`reach_by_number`]).
///
/// A `SIGKILL` resend that was delivered adds its member to `killed`: the kill's wait goes on to wait
/// for it, by its identity or, for a numbered one whose pidfd tells none, by its number in the group.
///
/// **The root** is judged by its own handle. For a `SIGKILL` it is passed
/// over here: [`settle_root`] reads its group and resends to it. The window above covers it too: a root that moves
/// itself to another group between that read and the resend is still killed. For any other signal it is probed through
/// its pidfd (`probe_root`); one with no pidfd (macOS) is a listed member like any other.
///
/// On Linux an empty listing is checked by `unlisted_refuser`.
pub(crate) fn converge(
    kernel: &dyn crate::identity::Kernel,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&dyn Root>,
    killed: &mut super::KillReach,
) -> Result<GroupState, ListingFailure> {
    #[cfg(test)]
    let listing_pgid = fault::listed(pgid);
    #[cfg(not(test))]
    let listing_pgid = pgid;
    let Listing {
        members: mut listed,
        #[cfg(target_os = "linux")]
        mut numbered,
        unreadable: mut unassessable,
    } = members(kernel, listing_pgid)?;
    #[cfg(test)]
    fault::run_after_listing();
    #[cfg(target_os = "linux")]
    let none_listed = listed.is_empty() && numbered.is_empty() && unassessable.is_empty();
    #[cfg(target_os = "linux")]
    let root_to_probe = root
        .filter(|_| signal != Signal::SIGKILL)
        .and_then(|root| Some((root, root.pidfd()?.fd)));
    #[cfg(target_os = "linux")]
    let by_its_handle = signal == Signal::SIGKILL || root_to_probe.is_some();
    #[cfg(not(target_os = "linux"))]
    let by_its_handle = signal == Signal::SIGKILL;
    if let (true, Some(root)) = (by_its_handle, root.map(Root::pid)) {
        listed.retain(|member| member.id.pid() != root);
        #[cfg(target_os = "linux")]
        numbered.retain(|(pid, _)| *pid != root);
        unassessable.retain(|(pid, _)| *pid != root);
    }
    let mut outcomes = Vec::new();
    #[cfg(target_os = "linux")]
    if let Some((root, fd)) = root_to_probe {
        outcomes.push(probe_root(kernel, root, fd, pgid, signal, delivery));
    }
    for m in &listed {
        let id = m.id;
        let mut delivered = false;
        let outcome = classify_member(id.pid(), id.is_alive_with(kernel), || {
            if signal == Signal::SIGKILL && excluded_from_sigkill_resend(id.pid(), m.system) {
                return never_resent();
            }
            if signal == Signal::SIGKILL {
                let reached = resend_sigkill(kernel, id, root);
                delivered = matches!(reached, Reached::Killed);
                reached
            } else {
                // A cooperative signal is never resent: it is only probed (see this fn's doc).
                probe_member(kernel, id.pid(), id, pgid, signal, delivery, root)
            }
        });
        if delivered {
            killed.members.push(id.into());
        }
        outcomes.push(reconfirm_survivor(outcome, || second_look(kernel, id, listing_pgid)));
    }
    #[cfg(target_os = "linux")]
    for (pid, why) in numbered {
        log::debug!(
            "containment::unix::group: pid {pid} has no identity ({report}), so it is reached by its number in pgid \
             {listing_pgid}",
            report = crate::error::Report(&why)
        );
        outcomes.push(reach_by_number(
            kernel,
            pid,
            listing_pgid,
            signal,
            delivery,
            root,
            killed,
        ));
    }
    let mut refused = Vec::new();
    for outcome in outcomes {
        match outcome {
            MemberOutcome::NotASurvivor => {}
            MemberOutcome::Survivor(pid, cause) => refused.push((pid, cause)),
            MemberOutcome::Unassessable(pid, cause) => unassessable.push((pid, cause)),
        }
    }
    let state = decide(refused, unassessable);
    #[cfg(target_os = "linux")]
    if let (true, GroupState::Cleared, Some(root)) = (none_listed, &state, root) {
        if delivery.reach != super::Reach::Group {
            return Ok(unlisted_refuser(kernel, pgid, root).unwrap_or(state));
        }
    }
    Ok(state)
}

/// Mirrors xnu's own `killpg1` exclusion set for the `SIGKILL` resend above: `killpg1` skips
/// `kernproc`, `initproc` (pid 1), and every `P_SYSTEM`-flagged process before it even counts a
/// group as reachable. `kernproc` (pid 0) never appears in a listed group's membership, so only
/// the other two need restating here — this crate's own per-member resend does not inherit
/// `killpg`'s kernel-side exclusion for free, and without it a live `P_SYSTEM` process would
/// receive a real `SIGKILL` that `killpg` itself would have refused to send. Pure, and tested
/// directly against synthetic pid/`system` combinations (`group_tests.rs`) rather than only
/// through `converge`'s live path.
///
/// `system` comes from the listing's own `Member::system` — real on macOS, always `false`
/// elsewhere, where no equivalent kernel flag exists to restate.
fn excluded_from_sigkill_resend(pid: RawPid, system: bool) -> bool {
    pid == 1 || system
}

/// The answer of a member that [`excluded_from_sigkill_resend`] leaves out.
fn never_resent() -> Reached {
    Reached::Unknown(Error::Unassessable {
        detail: "it is excluded from the SIGKILL resend (init, or a system process), so it was never reached"
            .to_owned(),
        source: None,
    })
}

/// Turn an accumulated pass into one verdict. Pure — a unit test drives all three shapes
/// without a real listing. A known refusal always wins over unresolved members elsewhere in
/// the same group (`Refused` is strictly more informative than a bare `Unlistable`), but the
/// unassessable pids are carried in `Refused`'s own `unassessable` field rather than merely
/// logged: a debug log line alone would be an incomplete payload on the one issue whose entire
/// point is not under-reporting teardown state.
fn decide(refused: Vec<(RawPid, Error)>, unassessable: Vec<(RawPid, Error)>) -> GroupState {
    if !refused.is_empty() {
        return GroupState::Refused { refused, unassessable };
    }
    if !unassessable.is_empty() {
        return GroupState::Unassessed { members: unassessable };
    }
    GroupState::Cleared
}

/// The friendly wrapper `unix.rs` calls: list `pgid`, converge on delivering `signal`, settle the
/// root of a `SIGKILL` into `killed` ([`settle_root`]), and turn a listing failure into
/// the same `Unlistable` shape a per-member `Unknown` produces. The verdict says nothing of that root.
///
/// `pgid <= 0` is a `debug_assert!`, not a runtime guard, here: it documents this module's own
/// contract (never called with an unaddressable group id) rather than pretending to be a
/// safety net for a dangerous syscall — the REAL guard, which runs before `killpg` is ever
/// called, is in `unix.rs`'s `signal_group` (this module's only production caller).
pub(crate) fn state(
    kernel: &dyn crate::identity::Kernel,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&dyn Root>,
    killed: &mut super::KillReach,
) -> GroupState {
    debug_assert!(
        pgid > 0,
        "group::state called with a non-positive pgid ({pgid}); the real guard belongs in the \
         caller, before any signal is sent — see unix.rs::signal_group"
    );
    let listed = converge(kernel, pgid, signal, delivery, root, killed);
    if let (Signal::SIGKILL, Some(root)) = (signal, root) {
        settle_root(kernel, pgid, root, killed);
    }
    listed.unwrap_or_else(|source| GroupState::Unlistable {
        detail: format!("process group {pgid} could not be listed after {signal}"),
        source,
    })
}

/// Test-only seam inside [`converge`].
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    thread_local! {
        static AFTER_LISTING: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static LIST_INSTEAD: Cell<Option<i32>> = const { Cell::new(None) };
    }

    /// While the guard lives, `converge` on this thread lists process group `pgid` instead of the
    /// one it was given, as it would once another group took the given group's number.
    #[cfg(target_os = "linux")]
    pub(crate) fn list_instead(pgid: i32) -> ListInstead {
        LIST_INSTEAD.with(|l| l.set(Some(pgid)));
        ListInstead(())
    }

    #[cfg(target_os = "linux")]
    #[must_use = "the listing names the given group again as soon as the guard is dropped"]
    pub(crate) struct ListInstead(());

    #[cfg(target_os = "linux")]
    impl Drop for ListInstead {
        fn drop(&mut self) {
            LIST_INSTEAD.with(|l| l.set(None));
        }
    }

    /// The group `converge` lists for `pgid`.
    pub(super) fn listed(pgid: i32) -> i32 {
        LIST_INSTEAD.with(Cell::get).unwrap_or(pgid)
    }

    /// Run `hook` in the NEXT `converge` on this thread, once `members(pgid)` has returned and
    /// before any member is signalled or classified: the window in which a member the listing
    /// saw can still fork a process the listing did not. Whether that fork can succeed is what
    /// tells apart a group that a prior `killpg` has doomed from one that only `converge`'s
    /// per-member resend will reach.
    pub(crate) fn set_after_listing(hook: impl FnOnce() + 'static) -> ArmedAfterListing {
        crate::oneshot_hook::arm(&AFTER_LISTING, hook)
    }
    pub(crate) fn run_after_listing() {
        crate::oneshot_hook::fire(&AFTER_LISTING);
    }
    pub(crate) type ArmedAfterListing = crate::oneshot_hook::Armed;
}

#[cfg(test)]
#[path = "group_tests.rs"]
mod group_tests;

#[cfg(test)]
#[path = "group_root_tests.rs"]
mod group_root_tests;

#[cfg(test)]
#[path = "group_sigcont_tests.rs"]
mod group_sigcont_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "group_refuser_tests.rs"]
mod group_refuser_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "group_hidepid_tests.rs"]
mod group_hidepid_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "group_namespace_tests.rs"]
mod group_namespace_tests;
