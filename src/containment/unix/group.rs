//! Process-group membership, and turning a signal-and-verify pass into a checkable list.
//!
//! `killpg` cannot answer "is the group down?" On both Unix platforms its return value
//! reports only whether *at least one* member took the signal, never who it skipped: Linux
//! returns 0 as soon as one `group_send_sig_info` succeeds (`kernel/signal.c`,
//! `__kill_pgrp_info`), and xnu returns `nfound > 0 ? 0 : (posix ? EPERM : ESRCH)`
//! (`bsd/kern/kern_sig.c`, `killpg1`). So a group holding one member we may signal and one we
//! may not reports plain success while the second keeps running — measured on both.
//! Darwin's undocumented third `kill` argument does not help: it only chooses which errno labels
//! `nfound == 0`, returning `ESRCH` for a live unsignalable group exactly as it does for an
//! all-zombie one (measured, macOS 26.5.2).
//!
//! So the group's actual membership decides (see `converge` below), and this module owns the
//! listing: `proc_listpids(PROC_PGRP_ONLY)` on macOS, `/proc` on Linux.

use std::sync::Arc;

use nix::sys::signal::Signal;

use crate::containment::treewalk::KillOutcome;
use crate::containment::{check_number, Root};
use crate::error::Error;
use crate::identity::{Kernel, Liveness, ProcessId, RawPid};

#[cfg_attr(target_os = "linux", path = "group/linux.rs")]
#[cfg_attr(target_os = "macos", path = "group/macos.rs")]
mod os;

use os::{members, Handle, NumberedMember};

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
    pub(crate) source: Option<Arc<Error>>,
}

/// A process group's listing: the members it found, and the pids it listed whose read failed, each with
/// the error that says why.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) members: Vec<Member>,
    /// Pids of the group that no identity could be made for: `/proc` hides the `stat` that holds it before Linux 6.9,
    /// or no descriptor was free. [`converge`] reaches each by its number.
    pub(crate) numbered: Vec<NumberedMember>,
    /// On Linux, pids whose group could not be asked: ones already seen in this group, and ones whose `stat` read failed
    /// without being refused.
    pub(crate) unreadable: Vec<(RawPid, Error)>,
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
    /// limitation of any `kill(2)`-based mechanism. `unassessable` carries any OTHER member whose
    /// state could not be determined at all — never silently dropped just because a confirmed
    /// refuser already settles the overall verdict; a caller reading the error should learn the
    /// group's true state may be WORSE than `refused` alone says, not just that one member refused.
    Refused {
        refused: Vec<(RawPid, Arc<Error>)>,
        unassessable: Vec<(RawPid, Arc<Error>)>,
    },
    /// Listed members' liveness could not be assessed at all, and no member is a confirmed refuser:
    /// nothing can be said about whether the group is down. Each member is held with the error that
    /// left it unassessed.
    Unassessed { members: Vec<(RawPid, Arc<Error>)> },
    /// Linux: the group's send was not taken and the listing shows nobody, and the group refuses signal 0 with `errno`.
    /// So it has a member that refuses signals and that `/proc` hides ([`os::unlisted_refuser`]).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux asks an unlisted group")
    )]
    HiddenRefuser { errno: nix::errno::Errno },
    /// Linux: the group's send was not taken and the listing shows nobody, and signal 0 did not tell whether that is so
    /// ([`os::unlisted_refuser`]), for the reason `why` and its `cause`.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux asks an unlisted group")
    )]
    Unasked { why: String, cause: Option<Arc<Error>> },
    /// The group's membership could not be listed: nothing can be said about whether the group is down.
    Unlistable { detail: String, source: ListingFailure },
}

/// What a pass over the group finds of one process of it. A process that is in another group has none: it is outside
/// the tree, whatever it does there.
#[derive(Debug, Clone)]
pub(crate) enum MemberOutcome {
    /// The signal reached it, or a `SIGKILL` found its exit begun. After a `SIGKILL` it may still be exiting, and the
    /// kill's wait waits for its exit.
    Delivered,
    /// It had exited: a zombie at the look, or gone at the resend or the probe.
    Ended,
    /// The OS refused the signal, or the probe that stands for it, with this error.
    Refused(Arc<Error>),
    /// It could not be looked at, opened or probed, or its send failed with an error that is no refusal: this error.
    /// Also a process that the `SIGKILL` resend leaves out ([`excluded_from_sigkill_resend`]). A failed open is final
    /// as a failed send is: every route opens the process by the same identity, so another would meet the same answer.
    NotAssessed(Arc<Error>),
    /// It was sent no `SIGKILL`, for a cause that says nothing of the process itself: the root's check failed, the
    /// root's place could not be read, or a marker holder could not be asked again whether it holds the marker. Another
    /// route may still send to it. Not a [`KillOutcome::NotOpened`](crate::containment::treewalk::KillOutcome::NotOpened),
    /// a process whose own open failed: that is [`NotAssessed`](Self::NotAssessed).
    NotTried(Arc<Error>),
}

impl MemberOutcome {
    fn refused(cause: Error) -> MemberOutcome {
        MemberOutcome::Refused(Arc::new(cause))
    }

    fn not_assessed(cause: Error) -> MemberOutcome {
        MemberOutcome::NotAssessed(Arc::new(cause))
    }

    pub(crate) fn not_tried(cause: Error) -> MemberOutcome {
        MemberOutcome::NotTried(Arc::new(cause))
    }

    /// Why the process may still run. `None`: it was reached, or had ended.
    pub(crate) fn into_failure(self) -> Option<Arc<Error>> {
        match self {
            MemberOutcome::Delivered | MemberOutcome::Ended => None,
            MemberOutcome::Refused(cause) | MemberOutcome::NotAssessed(cause) | MemberOutcome::NotTried(cause) => {
                Some(cause)
            }
        }
    }

    /// What `outcome`, that of the one `SIGKILL` to `pid` through a handle, says of it.
    pub(crate) fn of_kill(pid: RawPid, outcome: KillOutcome) -> MemberOutcome {
        match outcome {
            KillOutcome::Terminated | KillOutcome::Exited => MemberOutcome::Delivered,
            // Reaped before the send, or seen exited by its handle, or its pid names another process.
            KillOutcome::AlreadyGone => MemberOutcome::Ended,
            KillOutcome::Refused(refused) if crate::containment::root::is_refusal(&refused) => {
                log::debug!("containment::unix::group: SIGKILL to pid {pid} refused: EPERM");
                MemberOutcome::refused(refused)
            }
            KillOutcome::NotOpened(e) => {
                log::debug!(
                    "containment::unix::group: pid {pid} could not be opened, and was sent nothing: {report}",
                    report = crate::error::Report(&e)
                );
                MemberOutcome::not_assessed(e)
            }
            KillOutcome::Refused(e) => {
                log::debug!(
                    "containment::unix::group: SIGKILL to pid {pid} answered {report}, neither EPERM nor ESRCH",
                    report = crate::error::Report(&e)
                );
                MemberOutcome::not_assessed(e)
            }
        }
    }
}

/// The one `SIGKILL` by identity that a kill makes to the process `pid`, whose entry in the kill's record is `entry`,
/// and what the kill knows of the process after it.
///
/// A send that was tried is final but for an exit seen later:
///
/// - none, or [`NotTried`](MemberOutcome::NotTried): `send` runs, with no look before it;
/// - [`Refused`](MemberOutcome::Refused) or [`NotAssessed`](MemberOutcome::NotAssessed): `exited` looks at the
///   process, and one that has exited is [`Ended`](MemberOutcome::Ended);
/// - [`Delivered`](MemberOutcome::Delivered) or [`Ended`](MemberOutcome::Ended): neither.
///
/// `send` covers the send and, after one that was refused or not made, the [`second_look`]. Its `None` is a process
/// outside the tree, such as a refuser that left the group: it leaves the entry as it was, and another route that proves
/// the process a member may then send to it once.
pub(super) fn send_once(
    entry: &mut Option<MemberOutcome>,
    pid: RawPid,
    exited: impl FnOnce() -> bool,
    send: impl FnOnce() -> Option<MemberOutcome>,
) -> Option<MemberOutcome> {
    use MemberOutcome::{Delivered, Ended, NotAssessed, NotTried, Refused};
    match entry {
        None | Some(NotTried(_)) => replace(entry, pid, send()?),
        Some(Delivered | Ended) => {}
        Some(Refused(_) | NotAssessed(_)) => settle_exit(entry, pid, exited),
    }
    entry.clone()
}

/// Makes `entry`, of the process `pid`, [`Ended`](MemberOutcome::Ended) if it is a failure and `exited` says that the
/// process has exited. Any other entry is not looked at.
pub(super) fn settle_exit(entry: &mut Option<MemberOutcome>, pid: RawPid, exited: impl FnOnce() -> bool) {
    use MemberOutcome::{Ended, NotAssessed, NotTried, Refused};
    if matches!(entry, Some(Refused(_) | NotAssessed(_) | NotTried(_))) && exited() {
        replace(entry, pid, Ended);
    }
}

/// Puts `found` in `entry`, of the process `pid`. A failure it replaces is in no error, so it is logged.
fn replace(entry: &mut Option<MemberOutcome>, pid: RawPid, found: MemberOutcome) {
    use MemberOutcome::{NotAssessed, NotTried, Refused};
    if let Some(Refused(cause) | NotAssessed(cause) | NotTried(cause)) = entry.replace(found) {
        log::debug!(
            "containment::unix::group: what the kill found of pid {pid} replaces an earlier failure: {report}",
            report = crate::error::Report(&*cause)
        );
    }
}

/// One pass over the group `pgid`, after its send of `signal`.
struct Pass<'a> {
    kernel: &'a dyn Kernel,
    pgid: i32,
    signal: Signal,
    delivery: Delivery,
    root: Option<&'a dyn Root>,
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

/// How a pass judges the root.
enum RootLook {
    /// As a listed member like any other: it has no pidfd (macOS).
    AsListed,
    /// By its own handle, whether it is listed or not. `None`: it is outside the group, or this pass does not judge it.
    ByItsHandle(Option<MemberOutcome>),
}

/// Judges the process `member` holds: a look at whether it runs, then [`attempt`]. `None`: it is outside the group.
fn judge(pass: &Pass<'_>, member: &Handle) -> Option<MemberOutcome> {
    classify_member(member.liveness(pass), || attempt(pass, member))
}

/// The `SIGKILL` resend to `member`, or the probe that stands for any other signal, and the [`second_look`] at one that
/// refused, or whose resend the root's check stopped. `None`: it is outside the group.
fn attempt(pass: &Pass<'_>, member: &Handle) -> Option<MemberOutcome> {
    let pid = member.pid();
    let outcome = if pass.signal != Signal::SIGKILL {
        // A cooperative signal is never resent: it is only probed (see `converge`).
        member.probe(pass)
    } else if excluded_from_sigkill_resend(pid, member.system()) {
        Some(never_resent())
    } else {
        member.resend(pass)
    };
    second_look(pid, outcome, || member.place(pass))
}

/// What the pass's own verdict has of the process `member` holds. A `SIGKILL` goes to it by the kill's record `killed`
/// ([`KillReach::send_to`](super::KillReach::send_to)), where what came of it is, so the verdict has nothing (`None`).
/// Any other signal is [`judge`]d.
fn reach(pass: &Pass<'_>, member: &Handle, killed: &mut super::KillReach) -> Option<MemberOutcome> {
    if pass.signal != Signal::SIGKILL {
        return judge(pass, member);
    }
    killed.send_to(
        member.name(pass),
        || member.liveness(pass) == Liveness::Dead,
        || attempt(pass, member),
    );
    None
}

/// One process's outcome, decided from its already-read `Liveness` plus (whenever an
/// attempt could still teach us something) what the real check answers. Pure — a unit
/// test drives all combinations directly, without needing a real OS
/// condition for `Unknown` (which normally needs a permission-denying host like `hidepid`).
/// `attempt` is called for `Liveness::Alive` OR `Liveness::Unknown` — NOT only `Alive`.
/// Gating the attempt on `Alive` alone is guard-then-do backwards for an operation that is
/// idempotent and self-reporting: `SIGKILL`/a probe answers the permission question directly
/// and authoritatively, so gating the ATTEMPT on a separate LIVENESS QUERY that can itself be
/// denied — e.g. under App Sandbox / a hardened runtime, where `is_alive`'s own fallback can
/// legitimately answer `Unknown` for a foreign-uid member — needlessly turns a recoverable
/// teardown into `Error::Unassessable` without ever trying the one call that would have
/// answered the real question. Only a POSITIVE `Liveness::Dead` skips the attempt entirely
/// — there is nothing left to prove for a zombie, a departed pid, or a pid recycled onto an
/// unrelated process, however a signal/probe of the raw pid might answer.
fn classify_member(liveness: Liveness, attempt: impl FnOnce() -> Option<MemberOutcome>) -> Option<MemberOutcome> {
    match liveness {
        Liveness::Dead => Some(MemberOutcome::Ended),
        Liveness::Alive | Liveness::Unknown => attempt(),
    }
}

/// What signal 0 to the member `pid` by `sys` says of it, for the pass's signal.
///
/// `EPERM` and only `EPERM` classifies as a confirmed refusal; every other unexpected errno is
/// not assessed.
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
fn probed(pass: &Pass<'_>, pid: RawPid, sys: super::Sys<'_>) -> MemberOutcome {
    match super::probe_signal(super::Target::Member(pid), sys) {
        Ok(()) => MemberOutcome::Delivered,
        Err(nix::errno::Errno::ESRCH) => MemberOutcome::Ended,
        Err(e @ nix::errno::Errno::EPERM) => {
            if pass.signal == Signal::SIGCONT && took_sigcont(pid, pass.pgid, pass.delivery) {
                return MemberOutcome::Delivered;
            }
            // The common case for a genuine refuser, so not a warn.
            log::debug!("containment::unix::group: signal 0 to pid {pid} refused: EPERM");
            MemberOutcome::refused(Error::Io(e.into()))
        }
        Err(e) => {
            // Evidence neither of a refusal nor of an exit.
            log::warn!(
                "containment::unix::group: signal 0 to pid {pid} answered {report}, neither EPERM nor ESRCH",
                report = crate::error::Report(&e)
            );
            MemberOutcome::not_assessed(Error::Io(e.into()))
        }
    }
}

/// Whether the group `pgid`'s `SIGCONT` reached `pid`, whose signal 0 was refused: the send went to it, and it is in
/// the session the caller kept through the send.
fn took_sigcont(pid: RawPid, pgid: i32, delivery: Delivery) -> bool {
    if !delivery.went_to(pgid, pid) {
        log::debug!(
            "containment::unix::group: signal 0 to pid {pid} refused: EPERM, and the group's SIGCONT did not go to it \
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
                "containment::unix::group: signal 0 to pid {pid} refused: EPERM, but it is in this process's \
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
/// ([`check_number`]). `Err` is what the pass finds of the member when nothing may go out: a group with no
/// member left holds no listed process, so that process is outside it; any other failed check
/// leaves it unassessable, and its `SIGKILL` not tried.
fn root_check_before_send(
    root: Option<&dyn Root>,
    pid: RawPid,
    signal: Option<Signal>,
) -> Result<(), Option<MemberOutcome>> {
    let send = signal.map_or_else(|| "probed".to_owned(), |signal| format!("resent {signal}"));
    match check_number(root) {
        Ok(()) => Ok(()),
        Err(why @ crate::containment::NotItsGroup::Empty) => {
            log::debug!(
                "containment::unix::group: {why}, so pid {pid} is in another group, and is not {send}",
                why = crate::error::Report(&why)
            );
            Err(None)
        }
        Err(why) => {
            // A `SIGKILL`'s failure is in the kill's error.
            let level = signal.map_or(log::Level::Warn, |_| log::Level::Debug);
            log::log!(
                level,
                "containment::unix::group: {why}, so pid {pid} is not {send}; it is unassessable",
                why = crate::error::Report(&why)
            );
            let cause = Error::Unassessable {
                detail: format!("{why}, so it is not {send}"),
                source: why.cause(),
            };
            Err(Some(match signal {
                Some(_) => MemberOutcome::not_tried(cause),
                None => MemberOutcome::not_assessed(cause),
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
/// The open's answers map to a [`MemberOutcome`] as follows:
///
/// - `Ok(None)` (already gone) is `Ended`. That includes a reaped process-group leader
///   (`pidfd_open` `EINVAL`/`ENOENT`, which a `Pidfs` id takes as lost and a `Ticks` id settles by
///   `id.exists()` saying `Gone`) and a ptraced zombie thread, and a macOS pid that names another
///   process.
/// - A send that found the member's exit begun or finished, and the member not reaped
///   ([`Sent::Exited`](crate::signal::Sent::Exited)), is `Delivered`; one that found it gone, `Ended`; any other
///   `EPERM`, `Refused`.
/// - `Error::NotThreadGroupLeader` is `NotAssessed`, with no fallback. The kernel did answer:
///   this pid is a live thread, not a process. `kill(2)` on a tid signals the whole thread group
///   that owns it, which is not the member that was listed.
/// - `Error::Unsupported` (`pidfd_open` refused), `Error::Io` (a transient `pidfd_open` failure,
///   or a `poll` failure) and `Error::Unassessable` (identity denied, or the pid overflows the
///   pidfd interface) are `NotAssessed`, with no fallback to `kill(2)`: the member's identity
///   is told through the handle, so without one nothing proves that its pid still names the
///   listed member, and a bare pid is never signalled on a guess.
///
/// Never signals when `id.exists()` answers `Unknown` in the open: `pidfd_open` binds to whatever
/// holds the pid number now, so a recycled pid would be hit. The member is left unsignalled and
/// reported `Unassessable` (`hidepid` hosts, `Ticks` ids before 6.9).
fn resend_sigkill(kernel: &dyn Kernel, id: ProcessId, root: Option<&dyn Root>) -> Option<MemberOutcome> {
    match crate::os_process::open_with(kernel, id).map_err(crate::os_process::OpenFailure::into_open_error) {
        Ok(None) => Some(MemberOutcome::Ended),
        Ok(Some(os)) => resend_through(&*os, id.pid(), root),
        Err(e @ Error::NotThreadGroupLeader { .. }) => {
            log::debug!(
                "containment::unix::group: pid {} is a live thread, not a thread-group leader, so it \
                 is not signalled: {report}",
                id.pid(),
                report = crate::error::Report(&e)
            );
            Some(MemberOutcome::not_assessed(e))
        }
        // `Error::Unassessable`, or a variant added later: a statement about the PID itself, which
        // no kill(2) fallback resolves. Conservative, not a guess.
        Err(e) => {
            log::debug!(
                "containment::unix::group: pid {} could not be opened by identity: {report}",
                id.pid(),
                report = crate::error::Report(&e)
            );
            Some(MemberOutcome::not_assessed(e))
        }
    }
}

/// The `SIGKILL` resend to the member `pid` through its handle `os`, right after the root's check.
fn resend_through(
    os: &dyn crate::os_process::OsProcess,
    pid: RawPid,
    root: Option<&dyn Root>,
) -> Option<MemberOutcome> {
    match root_check_before_send(root, pid, Some(Signal::SIGKILL)) {
        Err(stopped) => stopped,
        Ok(()) => {
            let sent = os.signal(crate::signal::Sig::Kill);
            Some(MemberOutcome::of_kill(pid, KillOutcome::of(sent)))
        }
    }
}

/// Where a process of the tree is now, for one group.
#[derive(Debug)]
enum Place {
    /// In the group, and not seen to have exited.
    Inside,
    /// Not in the group: in another one, or its pid holds another process.
    Outside,
    Exited,
    /// Not seen to have exited, and its group could not be read, or not be proved to be its own, for this cause.
    Unread(Error),
}

impl Place {
    /// From `group`, whether the process is in the group, and whether it runs, which is asked of one not known to be
    /// outside.
    fn of(group: Result<bool, Error>, liveness: impl FnOnce() -> Liveness) -> Place {
        if let Ok(false) = group {
            return Place::Outside;
        }
        match (liveness(), group) {
            (Liveness::Dead, _) => Place::Exited,
            (Liveness::Alive | Liveness::Unknown, Ok(_)) => Place::Inside,
            (Liveness::Alive | Liveness::Unknown, Err(cause)) => Place::Unread(cause),
        }
    }
}

/// Where `root` is, for a kill of group `pgid`. A root whose exit was seen is not read.
fn root_place(kernel: &dyn Kernel, pgid: i32, root: &dyn Root) -> Place {
    use crate::signal::RootState;
    if root.exit_seen() {
        return Place::Exited;
    }
    match root.state() {
        RootState::Reaped | RootState::Unpinned => Place::Exited,
        RootState::Unreaped | RootState::Unknown(_) => os::root_group(kernel, pgid, root),
    }
}

/// Settles the root of a `SIGKILL` to group `pgid` into `killed`, by the handle that holds it and never by the
/// group's listing, which can fail, or leave the root out (`hidepid`). It gets the one send every member gets
/// ([`KillReach::send_to_root`](super::KillReach::send_to_root)), and that send's answer says whether the kill
/// reached it.
///
/// Its place is read before the send. One that has exited was reached. One in another group is outside the tree: not
/// reached, and sent nothing. The place of one that refuses is read again ([`second_look`]).
fn settle_root(kernel: &dyn Kernel, pgid: i32, root: &dyn Root, killed: &mut super::KillReach) {
    let pid = root.pid();
    let place = || root_place(kernel, pgid, root);
    let send = || match place() {
        Place::Inside => {
            let sent = crate::containment::root::kill_root(root, false);
            second_look(pid, Some(MemberOutcome::of_kill(pid, KillOutcome::of(sent))), place)
        }
        Place::Exited => Some(MemberOutcome::Ended),
        Place::Unread(cause) => Some(MemberOutcome::not_tried(cause)),
        Place::Outside => {
            log::debug!("containment::unix::group: the root (pid {pid}) is not in pgid {pgid}; it is sent nothing");
            None
        }
    };
    killed.send_to_root(pid, || matches!(place(), Place::Exited), send);
}

/// Where the member listed as `id` is, for group `pgid`: its group, then whether it runs. On Linux a member
/// whose `stat` cannot be read is asked for its group by its number.
fn member_place(kernel: &dyn Kernel, id: ProcessId, pgid: i32) -> Place {
    use crate::identity::{Candidate, GroupRead};
    let pid = id.pid();
    let group = match crate::identity::group_member(kernel, Candidate::Process(id), pgid as RawPid) {
        GroupRead::Member { .. } => Ok(true),
        GroupRead::Elsewhere | GroupRead::Gone => Ok(false),
        GroupRead::Unknown(_) if os::number_left_group(kernel, pgid, pid) => Ok(false),
        GroupRead::Unknown(cause) => Err(unread(pid, cause)),
    };
    Place::of(group, || id.is_alive_with(kernel))
}

/// Looks at a process's [`Place`] once more before its failure is final, where it refused its signal or its `SIGKILL` was
/// not tried. One that has exited has ended, and one outside the group is outside the tree: neither is a survivor.
/// Any other outcome is not looked at.
///
/// - A foreign-uid member that exited just before the send or probe still answers `EPERM` (measured: a foreign-uid
///   zombie answers as a live refuser does).
/// - A send that the root's check stopped did not ask the member anything, and the group's own `SIGKILL` may have ended
///   it.
///
/// The group is read after the probe's session read. A group lies inside one session, so a member still
/// in it then was in the group's session at that read.
///
/// **`Liveness::Unknown` and an unread group keep the failure:** a failed read is no evidence of an exit. A definite
/// `Dead` still downgrades, the group read or not.
fn second_look(pid: RawPid, outcome: Option<MemberOutcome>, look: impl FnOnce() -> Place) -> Option<MemberOutcome> {
    let Some(MemberOutcome::Refused(_) | MemberOutcome::NotTried(_)) = outcome else {
        return outcome;
    };
    match look() {
        Place::Exited => {
            log::debug!(
                "containment::unix::group: pid {pid}, which refused its signal or was not sent it, has exited, so it \
                 is no survivor"
            );
            Some(MemberOutcome::Ended)
        }
        Place::Outside => {
            log::debug!(
                "containment::unix::group: pid {pid}, which refused its signal or was not sent it, is not in the \
                 group any more, so it is outside the tree, and no survivor"
            );
            None
        }
        Place::Inside => outcome,
        Place::Unread(cause) => {
            log::debug!(
                "containment::unix::group: pid {pid} refused its signal or was not sent it, and its group could not \
                 be read again, so that stands: {report}",
                report = crate::error::Report(&cause)
            );
            outcome
        }
    }
}

/// List `pgid` once, classify every member, and decide the group's verdict. Runs the loop to
/// completion — a member that is `NotAssessed` does NOT short-circuit the pass:
/// on the `SIGKILL` path `converge` is the delivery mechanism itself, so cutting the loop
/// short would silently skip signalling every member listed after it. `decide` (below) is
/// what turns the fully-accumulated result into one verdict.
///
/// A pid excluded from the `SIGKILL` resend (see `excluded_from_sigkill_resend`, just below)
/// is `NotAssessed`, NOT `Ended`: it was never actually reached, so folding it into
/// "not a survivor" would manufacture a false `Ok`.
///
/// **The group's number, and each resend.** The listing names members by `pgid`, a number that
/// stays the root's group only while the group has a member: on Linux 6.9+ the root's pidfd shows
/// that exactly, and elsewhere the root's state stands in for it (unreaped). Each `SIGKILL` resend
/// and each probe checks the root ([`check_number`]) first. A `SIGKILL` resend opens the
/// member by its identity before that check (see `containment::unix`'s module doc); a member that cannot be opened
/// is unassessable and not signalled. A member whose root check fails is not signalled, and is unassessable unless a
/// `SIGKILL`'s [`second_look`] finds that it has exited; on 6.9+, once the group has no member left, it is in another
/// group that took the number, and is not a survivor. A change between a check and the send is not seen: the window
/// `Child::kill_tree` documents.
///
/// A [`numbered`](Listing::numbered) member is reached after the others, by its number ([`os::reach_numbered`]).
///
/// A `SIGKILL` pass sends by the kill's record `killed` ([`KillReach`](super::KillReach)): a member that an earlier pass
/// settled is sent nothing. What the pass finds of a member goes to that record, whose kill makes one error of all its
/// passes ([`KillReach::tree_kill`](super::KillReach::tree_kill)). So does a pid whose read failed. The pass's verdict
/// has only a numbered member that could not be opened, which has no name there.
///
/// **The root** is judged by its own handle. For a `SIGKILL` it is passed
/// over here: [`settle_root`] reads its group and resends to it. The window above covers it too: a root that moves
/// itself to another group between that read and the resend is still killed. For any other signal it is probed through
/// its pidfd ([`os::judge_root`]); one with no pidfd (macOS) is a listed member like any other.
///
/// An empty listing is checked by [`os::unlisted_refuser`].
pub(crate) fn converge(
    kernel: &dyn Kernel,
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
        mut numbered,
        mut unreadable,
    } = members(kernel, listing_pgid)?;
    #[cfg(test)]
    fault::run_after_listing();
    let none_listed = listed.is_empty() && numbered.is_empty() && unreadable.is_empty();
    let pass = |pgid| Pass {
        kernel,
        pgid,
        signal,
        delivery,
        root,
    };
    let mut outcomes = Vec::new();
    if let Some(root) = root {
        let root_look = match signal {
            Signal::SIGKILL => RootLook::ByItsHandle(None),
            _ => os::judge_root(&pass(pgid), root),
        };
        if let RootLook::ByItsHandle(outcome) = root_look {
            let root = root.pid();
            listed.retain(|member| member.id.pid() != root);
            numbered.retain(|member| member.pid() != root);
            unreadable.retain(|(pid, _)| *pid != root);
            outcomes.push((root, outcome));
        }
    }
    let unassessable = if signal == Signal::SIGKILL {
        let read = |pid| {
            listed.iter().any(|member| member.id.pid() == pid) || numbered.iter().any(|member| member.pid() == pid)
        };
        killed.note_unread(read, unreadable);
        Vec::new()
    } else {
        unreadable.into_iter().map(|(pid, why)| (pid, Arc::new(why))).collect()
    };
    let pass = pass(listing_pgid);
    for member in listed {
        outcomes.push((member.id.pid(), reach(&pass, &Handle::listed(member), killed)));
    }
    outcomes.extend(os::reach_numbered(&pass, numbered, killed));
    let state = verdict(outcomes, unassessable);
    if let (true, GroupState::Cleared, Some(root)) = (none_listed, &state, root) {
        if delivery.reach != super::Reach::Group {
            return Ok(os::unlisted_refuser(kernel, pgid, root).unwrap_or(state));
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
fn never_resent() -> MemberOutcome {
    MemberOutcome::not_assessed(Error::Unassessable {
        detail: "it is excluded from the SIGKILL resend (init, or a system process), so it was never reached"
            .to_owned(),
        source: None,
    })
}

/// The verdict over `outcomes`, what was found of each process, and `unassessable`, others that could not be assessed
/// ([`decide`]).
pub(super) fn verdict(
    outcomes: impl IntoIterator<Item = (RawPid, Option<MemberOutcome>)>,
    mut unassessable: Vec<(RawPid, Arc<Error>)>,
) -> GroupState {
    let mut refused = Vec::new();
    for (pid, outcome) in outcomes {
        match outcome {
            None | Some(MemberOutcome::Delivered | MemberOutcome::Ended) => {}
            Some(MemberOutcome::Refused(cause)) => refused.push((pid, cause)),
            Some(MemberOutcome::NotAssessed(cause) | MemberOutcome::NotTried(cause)) => {
                unassessable.push((pid, cause));
            }
        }
    }
    decide(refused, unassessable)
}

/// Turn an accumulated pass into one verdict. Pure — a unit test drives all three shapes
/// without a real listing. A known refusal always wins over unresolved members elsewhere in
/// the same group (`Refused` is strictly more informative than a bare `Unlistable`), but the
/// unassessable pids are carried in `Refused`'s own `unassessable` field rather than merely
/// logged: a debug log line alone would be an incomplete payload on the one issue whose entire
/// point is not under-reporting teardown state.
fn decide(refused: Vec<(RawPid, Arc<Error>)>, unassessable: Vec<(RawPid, Arc<Error>)>) -> GroupState {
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
/// the same `Unlistable` shape a per-member `Unknown` produces. The verdict of a `SIGKILL` says nothing of the root, nor
/// of any other process that `killed` has.
///
/// `pgid <= 0` is a `debug_assert!`, not a runtime guard, here: it documents this module's own
/// contract (never called with an unaddressable group id) rather than pretending to be a
/// safety net for a dangerous syscall — the REAL guard, which runs before `killpg` is ever
/// called, is in `unix.rs`'s `signal_group` (this module's only production caller).
pub(crate) fn state(
    kernel: &dyn Kernel,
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
