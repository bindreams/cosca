//! The root of a tree whose mechanism sends by the root's pid (a process group, a macOS fd marker's
//! group), and what such a mechanism does about the number from one look at it.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::Error;
use crate::identity::RawPid;
use crate::os_process::drive::{Step, Waitable};
use crate::os_process::ExitWait;
#[cfg(unix)]
use crate::signal::RootState;
use crate::signal::{Sent, Sig};

/// What is known of a root's exit, in the root's own handle ([`OwnedChild`](crate::child::owned::OwnedChild),
/// [`Process`](crate::Process), or the walk's own [`ByIdentity`](crate::containment::treewalk::ByIdentity)): two facts,
/// neither of which implies the other, each set and never cleared, since an ended root does not run again.
#[derive(Debug, Default)]
pub(crate) struct RootExit {
    certain: AtomicBool,
    seen: AtomicBool,
}

impl RootExit {
    /// A `SIGKILL` through the root's handle was delivered or found its exit begun, a kill of its tree reached it or
    /// found it ended, as that kill or a later call saw ([`Tree::kill`](crate::containment::Tree::kill)), or a drain
    /// showed it in the tree that drained ([`Child::record_drain`](crate::Child::record_drain)).
    pub(crate) fn record_certain(&self) {
        self.certain.store(true, Ordering::SeqCst);
    }

    /// Whether the root's exit is recorded as certain, so that a wait for it is for an exit already caused. A root with
    /// no such record may run for ever.
    pub(crate) fn is_certain(&self) -> bool {
        self.certain.load(Ordering::SeqCst)
    }

    /// A look through the root's handle found that it has exited, reaped or not. An exit that has only begun is not
    /// seen: the root may run on for a while, and is still waited for.
    pub(crate) fn record_seen(&self) {
        self.seen.store(true, Ordering::SeqCst);
    }

    /// Whether a look found the root exited, so that nobody looks again and it is sent nothing. A zombie may still be
    /// held by its tracer.
    pub(crate) fn is_seen(&self) -> bool {
        self.seen.load(Ordering::SeqCst)
    }
}

/// A wait for the exit of the process that `exit` is the record of: `wait`, the process's own, unless the exit is
/// recorded as seen. It records the exit it sees.
pub(crate) struct RecordedExitWait<'a> {
    pub(crate) exit: &'a RootExit,
    pub(crate) wait: ExitWait<'a>,
}

impl Waitable for RecordedExitWait<'_> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        if self.exit.is_seen() {
            return Ok(Step::Done(()));
        }
        let step = self.wait.look()?;
        if matches!(step, Step::Done(())) {
            self.exit.record_seen();
        }
        Ok(step)
    }

    fn block_failed(&mut self, e: Error) -> Result<(), Error> {
        self.wait.block_failed(e)
    }
}

/// The root of a tree, asked right before each send by its pid: the answer serves that send alone,
/// so no checked pid outlives the send it was checked for. Every call that takes one takes
/// `Option<&dyn Root>`; `None` for a caller whose mechanism names neither a group nor a walk, which
/// never sends by the root's pid or to the root itself. A tree call and a drop alike get the same
/// answer for the same root.
pub(crate) trait Root {
    fn pid(&self) -> u32;

    /// The record of the root's exit.
    fn exit(&self) -> &RootExit;

    /// Send `sig` to the root through the handle that holds it, the one route a walk sends the root
    /// its own signal by, with no second open of its identity. [`Sent::Gone`] when the root is no
    /// longer the process held. A root whose exit the handle has seen is sent nothing: [`Sent::Exited`].
    fn signal(&self, sig: Sig) -> Result<Sent, Error>;

    /// Whether the root has exited, reaped or not: one look, with no wait, unless the call that holds this root
    /// already saw the exit.
    fn exited(&self) -> Result<bool, Error>;

    /// Whether the root's handle, or the call that holds it, already saw it exited, which stays true. No read.
    #[cfg(unix)]
    fn exit_seen(&self) -> bool {
        self.exit().is_seen()
    }

    /// What the root's own handle shows now ([`RootState`]), read live: right before each send by
    /// the root's pid.
    #[cfg(unix)]
    fn state(&self) -> RootState;

    /// The state a mechanism decides what to send on, asked once per call ([`look`]). It is
    /// [`state`](Root::state), unless the caller took the look first, to word its report from it
    /// ([`Seen`]).
    #[cfg(unix)]
    fn look_state(&self) -> RootState {
        self.state()
    }

    /// Linux: the root's pidfd, if it has one, with the kernel its handle asks. A send through it
    /// with `PIDFD_SIGNAL_PROCESS_GROUP` names the group exactly: the kernel resolves it from the
    /// pidfd's process, never from a number.
    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<RootPidfd<'_>>;
}

/// Sends the root of a tree's kill its own `SIGKILL` through its handle, and settles the answer: the one way such a
/// kill sends it. `exit_seen`: the caller saw the exit begin, so a refusal needs no look.
pub(crate) fn kill_root(root: &dyn Root, exit_seen: bool) -> Result<Sent, Error> {
    settle_refusal(root.pid(), root.signal(Sig::Kill), || {
        if exit_seen {
            Ok(true)
        } else {
            root.exited()
        }
    })
}

/// `sent`, the answer of the one send to process `pid` through its handle, with a refusal settled by `exited`, one
/// look at the process. An exiting process of another user keeps its credentials until it is reaped, so its refusal
/// is no failed send: it is [`Sent::Exited`]. A look that fails leaves the refusal as the answer, and is logged at
/// debug.
pub(crate) fn settle_refusal(
    pid: RawPid,
    sent: Result<Sent, Error>,
    exited: impl FnOnce() -> Result<bool, Error>,
) -> Result<Sent, Error> {
    let refused = match sent {
        Err(refused) if is_refusal(&refused) => refused,
        answer => return answer,
    };
    match exited() {
        Ok(true) => {
            log::debug!(
                "pid {pid} refused its signal and is exiting or has exited ({report})",
                report = crate::error::Report(&refused)
            );
            Ok(Sent::Exited)
        }
        Ok(false) => Err(refused),
        Err(look) => {
            log::debug!(
                "pid {pid} refused its signal ({refusal}) and could not be looked at after it: {look}",
                refusal = crate::error::Report(&refused),
                look = crate::error::Report(&look)
            );
            Err(refused)
        }
    }
}

/// Whether `error`, of a signal sent through a handle, is the OS's refusal, or the
/// [`Unkillable`](crate::error::ElevationErrorKind::Unkillable) that a root's handle words it as when the root runs
/// as another user ([`kill_root`]).
pub(crate) fn is_refusal(error: &Error) -> bool {
    match error {
        Error::Io(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
        Error::Elevation { kind, .. } => *kind == crate::error::ElevationErrorKind::Unkillable,
        _ => false,
    }
}

/// Linux: a root's pidfd, and the kernel its handle asks, which makes a send through the pidfd to the
/// root's group where it takes the flag
/// ([`group_send`](crate::containment::unix::group_send)).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) struct RootPidfd<'a> {
    pub(crate) fd: std::os::fd::BorrowedFd<'a>,
    pub(crate) kernel: &'a dyn crate::identity::Kernel,
}

/// A root whose [`look_state`](Root::look_state) is a look its caller already took (a drop's, which
/// words its report from the same look), so the one look decides the kill and the report. Each send
/// by the pid still reads the root's own [`state`](Root::state).
#[cfg(unix)]
pub(crate) struct Seen<'a> {
    root: &'a dyn Root,
    look: RootState,
}

#[cfg(unix)]
impl<'a> Seen<'a> {
    pub(crate) fn new(root: &'a dyn Root, look: RootState) -> Seen<'a> {
        Seen { root, look }
    }
}

#[cfg(unix)]
impl Root for Seen<'_> {
    fn pid(&self) -> u32 {
        self.root.pid()
    }

    fn exit(&self) -> &RootExit {
        self.root.exit()
    }

    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        self.root.signal(sig)
    }

    fn exited(&self) -> Result<bool, Error> {
        if self.exit_seen() {
            return Ok(true);
        }
        self.root.exited()
    }

    /// A root the caller saw reaped, or saw as a zombie launchd holds, has exited.
    fn exit_seen(&self) -> bool {
        matches!(self.look, RootState::Reaped | RootState::Unpinned) || self.root.exit_seen()
    }

    fn state(&self) -> RootState {
        self.root.state()
    }

    fn look_state(&self) -> RootState {
        self.look.clone()
    }

    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<RootPidfd<'_>> {
        self.root.pidfd()
    }
}

/// Whether the root's pid still names its process group, read now. Called right before each signal
/// sent by that number, and its answer serves that send alone: where a pid check cannot be made atomic
/// with its send, the two are back to back.
///
/// The root's pidfd decides where it can ([`through_the_pidfd`]); a group it shows empty is
/// [`NotItsGroup::Empty`]. Elsewhere the root's [`state`](Root::state) answers ([`number_holds`]), as
/// it does when the probe failed; a refusal then carries the probe's error beside its own cause, and
/// the failure is logged at debug.
#[cfg(unix)]
pub(crate) fn check_number(root: Option<&dyn Root>) -> Result<(), NotItsGroup> {
    #[cfg(test)]
    crate::send_log::record_group(crate::send_log::GroupStep::Check);
    let Some(root) = root else {
        debug_assert!(false, "a send by the root's number was given no root to check");
        return Err(NotItsGroup::NoRoot);
    };
    let probe = match probe_group(root) {
        Ok(Some(true)) => return Ok(()),
        Ok(Some(false)) => return Err(NotItsGroup::Empty),
        Ok(None) => None,
        Err(cause) => {
            log::debug!(
                "a signal-0 send to a process group through its root's pidfd could not say whether it has a member, so the root's state decides: {report}",
                report = crate::error::Report(&*cause)
            );
            Some(cause)
        }
    };
    number_holds(root, root.state()).map_err(|refusal| NotItsGroup::unproven(refusal, probe))
}

/// Linux: whether the root's group still has a member, zombies included, from a signal-0 send through
/// the root's pidfd with `PIDFD_SIGNAL_PROCESS_GROUP`, which names the group exactly whoever reaped
/// the root. While it has one, its number is still its own: the kernel does not reissue a pid that is
/// any process's group id. `Ok(None)` where the send is answered as a kernel without the flag (before
/// 6.9, or a filter on this thread; [`group_send`](crate::containment::unix::group_send)), or the root
/// has no pidfd, and everywhere but Linux: the root's state answers. `Err`: the probe failed with an errno that says nothing of the
/// group (the kernel gives `EPERM` for a group whose every member is another user's, and a seccomp
/// filter may give it for any group).
#[cfg(target_os = "linux")]
fn probe_group(root: &dyn Root) -> Result<Option<bool>, std::sync::Arc<Error>> {
    let Some(pidfd) = root.pidfd() else {
        return Ok(None);
    };
    match crate::containment::unix::group_send(pidfd, None) {
        None => Ok(None),
        Some(Ok(())) => Ok(Some(true)),
        Some(Err(nix::errno::Errno::ESRCH)) => Ok(Some(false)),
        Some(Err(errno)) => Err(std::sync::Arc::new(probe_error(errno as i32))),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn probe_group(_root: &dyn Root) -> Result<Option<bool>, std::sync::Arc<Error>> {
    Ok(None)
}

/// The error of a group probe through the root's pidfd that failed with the raw errno `errno`.
#[cfg(target_os = "linux")]
fn probe_error(errno: i32) -> Error {
    Error::Unassessable {
        detail: "a signal-0 send to the root's process group through its pidfd failed".to_owned(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(errno))),
    }
}

/// Why the root's pid may not be taken to name the root's group: what the root's own handle and the
/// pid's own read together show. The one verdict every reader of the root's number asks, with its
/// text worded here.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code, reason = "only Unix sends by the root's pid"))]
pub(crate) enum Refusal {
    /// Something else reaped the root.
    ReapedElsewhere(RawPid),
    /// The root's handle could not say whether it was reaped.
    Unsure(RawPid, std::sync::Arc<std::io::Error>),
    /// This process does not pin the root (macOS: launchd holds its zombie).
    Unpinned(RawPid),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::ReapedElsewhere(pid) => write!(f, "the root (pid {pid}) was reaped elsewhere"),
            Refusal::Unsure(pid, _) => write!(
                f,
                "the root's own handle could not say whether it (pid {pid}) was reaped"
            ),
            Refusal::Unpinned(pid) => write!(f, "the root (pid {pid}) is not pinned by this process"),
        }
    }
}

impl std::error::Error for Refusal {
    /// The error of a handle that could not say.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Refusal::Unsure(_, e) => Some(&**e),
            _ => None,
        }
    }
}

#[cfg(unix)]
impl Refusal {
    /// The handle's error, shared ([`crate::error::shared_io`]).
    pub(crate) fn cause(&self) -> Option<std::sync::Arc<crate::error::Error>> {
        match self {
            Refusal::Unsure(_, e) => Some(crate::error::shared_io_cause(e)),
            _ => None,
        }
    }

    /// The causes of a refusal that a group probe failed with `probe` after (Linux 6.9+): its own, if
    /// it has any, then the probe's error, as an [`Error::Several`] when that is two or more. The
    /// carriers of a failed probe ([`NumberLook::MayNameAnother`],
    /// [`Why::MayNameAnother`](crate::containment::skip::Why::MayNameAnother),
    /// [`NotItsGroup::Unproven`]) hold it beside the refusal, whose own cause stands where no probe failed.
    fn cause_after(&self, probe: std::sync::Arc<Error>) -> std::sync::Arc<Error> {
        Error::joined_cause(self.cause(), [probe])
    }

    /// The state of the root this refusal was made from ([`number_holds`]).
    pub(crate) fn state(&self) -> RootState {
        match self {
            Refusal::ReapedElsewhere(_) => RootState::Reaped,
            Refusal::Unsure(_, e) => RootState::Unknown(std::sync::Arc::clone(e)),
            Refusal::Unpinned(_) => RootState::Unpinned,
        }
    }
}

/// Whether `root`'s pid still names its process group, from `state`, the root's own handle's answer.
/// `Ok` only while the root is unreaped.
#[cfg(unix)]
pub(crate) fn number_holds(root: &dyn Root, state: RootState) -> Result<(), Refusal> {
    let pid = root.pid();
    match state {
        RootState::Unreaped => Ok(()),
        RootState::Reaped => Err(Refusal::ReapedElsewhere(pid)),
        RootState::Unknown(e) => Err(Refusal::Unsure(pid, e)),
        RootState::Unpinned => Err(Refusal::Unpinned(pid)),
    }
}

/// What a mechanism that names (part of) its tree by the root's number sends, from one look at the
/// root ([`look`]).
#[cfg(unix)]
pub(crate) enum NumberLook {
    /// As far as the look shows, the number names the root: everything is sent.
    Trusted,
    /// macOS: the root is `Unpinned` or `Unknown`, so only what names the tree by identity is sent.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code, reason = "only macOS reports it"))]
    Untrusted(RootState),
    /// The pid may name another process, for `refusal`'s reason; an [`Unsure`](Refusal::Unsure) root's
    /// handle still reaches the root exactly, if it reaches it at all. `causes` (Linux 6.9+): the refusal's
    /// cause joined with the error of the group probe that failed and left the look to the refusal
    /// ([`Refusal::cause_after`]).
    MayNameAnother {
        refusal: Refusal,
        causes: Option<std::sync::Arc<Error>>,
    },
    /// Linux 6.9+: the root is reaped, and its pidfd shows its group has no member left, so there is
    /// no tree to signal and nothing is sent.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux has a pidfd"))]
    GroupGone,
}

#[cfg(unix)]
impl NumberLook {
    /// The look of a root whose number `refusal` stops, whichever read of it did: the one look of a call
    /// ([`look`]), or the check right before a send ([`check_number`]).
    pub(crate) fn refused(refusal: Refusal, causes: Option<std::sync::Arc<Error>>) -> NumberLook {
        #[cfg(target_os = "macos")]
        if !matches!(refusal, Refusal::ReapedElsewhere(_)) {
            return NumberLook::Untrusted(refusal.state());
        }
        debug_assert!(
            !matches!(refusal, Refusal::Unpinned(_)),
            "only macOS reports an unpinned root, and it is answered above"
        );
        NumberLook::MayNameAnother { refusal, causes }
    }
}

/// [`NumberLook`] from one read of `root`'s state; see [`through_the_pidfd`].
#[cfg(unix)]
pub(crate) fn look(root: &dyn Root) -> NumberLook {
    match number_holds(root, root.look_state()) {
        Ok(()) => NumberLook::Trusted,
        Err(refusal) => NumberLook::refused(refusal, None),
    }
}

/// Linux: `look` for a process group whose root's pid may name another process, decided again by
/// the root's pidfd where its kernel has `PIDFD_SIGNAL_PROCESS_GROUP` ([`probe_group`]). The pidfd
/// decides: it names the group exactly whoever reaped the root, and while the group has a member its
/// number is still its own. While the group has a member it is signalled as usual:
/// the group's own signal goes through the pidfd, and each send by its number is checked the same
/// way ([`check_number`]). A reaped root's group with no member left is [`NumberLook::GroupGone`]. A
/// root its handle cannot answer for keeps its look, as does a kernel without the flag; a probe that
/// failed is kept beside the refusal.
#[cfg(target_os = "linux")]
pub(crate) fn through_the_pidfd(look: NumberLook, root: &dyn Root) -> NumberLook {
    let NumberLook::MayNameAnother { refusal, causes } = look else {
        return look;
    };
    debug_assert!(causes.is_none(), "a look at the root's state probes nothing");
    let causes = match probe_group(root) {
        Ok(Some(true)) => {
            log::debug!(
                "{refusal}, but its pidfd names its process group exactly, which still has a member: it is signalled",
                refusal = crate::error::Report(&refusal)
            );
            return NumberLook::Trusted;
        }
        Ok(Some(false)) if !matches!(refusal, Refusal::Unsure(..)) => return NumberLook::GroupGone,
        Ok(_) => None,
        Err(cause) => {
            log::debug!(
                "{refusal}, and its pidfd could not say whether its process group has a member, so the look keeps its refusal: {report}",
                refusal = crate::error::Report(&refusal),
                report = crate::error::Report(&*cause)
            );
            Some(refusal.cause_after(cause))
        }
    };
    NumberLook::MayNameAnother { refusal, causes }
}

/// Why [`check_number`] refused a send by the group's number.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum NotItsGroup {
    /// Linux 6.9+: the root's pidfd shows the group has no member left, so it can gain none: a
    /// process listed by its number is in another group that took the number.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux has a pidfd"))]
    Empty,
    /// Nothing shows the number is still the group's, for the refusal's reason; the optional error is
    /// the failed group probe (Linux 6.9+), joined to the causes ([`Refusal::cause_after`]).
    Unproven(Refusal, Option<std::sync::Arc<Error>>),
    /// The send was given no root to check.
    NoRoot,
}

#[cfg(unix)]
impl std::fmt::Display for NotItsGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotItsGroup::Empty => f.write_str("the root's process group has no member left"),
            NotItsGroup::Unproven(why, _) => std::fmt::Display::fmt(why, f),
            NotItsGroup::NoRoot => f.write_str("no root was given to check"),
        }
    }
}

#[cfg(unix)]
impl std::error::Error for NotItsGroup {
    /// The refusal says its own words; the source is the refusal's cause, joined with a failed
    /// probe's error when there is one. This layer adds no words.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NotItsGroup::Unproven(why, None) => std::error::Error::source(why),
            NotItsGroup::Unproven(_, Some(joined)) => Some(&**joined),
            NotItsGroup::Empty | NotItsGroup::NoRoot => None,
        }
    }
}

#[cfg(unix)]
impl NotItsGroup {
    /// [`Unproven`](NotItsGroup::Unproven) for `refusal`, after the group probe that failed with
    /// `probe`, if one did.
    pub(crate) fn unproven(refusal: Refusal, probe: Option<std::sync::Arc<Error>>) -> NotItsGroup {
        let joined = probe.map(|probe| refusal.cause_after(probe));
        NotItsGroup::Unproven(refusal, joined)
    }

    /// The error behind this refusal, as the `source` of an error that says it.
    pub(crate) fn cause(&self) -> Option<std::sync::Arc<Error>> {
        match self {
            NotItsGroup::Unproven(why, None) => why.cause(),
            NotItsGroup::Unproven(_, Some(joined)) => Some(std::sync::Arc::clone(joined)),
            NotItsGroup::Empty | NotItsGroup::NoRoot => None,
        }
    }
}

#[cfg(all(test, unix))]
#[path = "root_tests.rs"]
mod root_tests;
