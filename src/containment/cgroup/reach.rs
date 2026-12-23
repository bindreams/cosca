//! Whether a task is in a leaf's cgroup subtree, by reads that each end: none waits on the task.
//!
//! - **Linux 6.13+:** `PIDFD_GET_INFO`'s cgroup id, through the task's pidfd, compared with the
//!   leaf's own id. Another id is looked for among the cgroups under the leaf: those its sweep
//!   removed, then those a walk of the leaf's descendants finds.
//! - **Otherwise:** `/proc/<pid>/cgroup`'s path, compared with the leaf's. A `hidepid` `/proc`
//!   hides it for a task of another user (a root front), so an elevated spawn that would need it
//!   is refused, and a host where neither reads places a task offers no leaf (see [`front_placement`]).
//!
//! What a read says of a task killed through the leaf and then moved by someone else is on
//! [`Command::contain`](crate::Command::contain).

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use super::parse::{is_at_or_under, parse_v2_relative_path};
use super::KillRecord;
use crate::child::owned::teardown::Reach;
use crate::child::owned::{ChildWaitOutcome, OwnedChild};
use crate::error::Error;
use crate::os_process::child::{ExitRecord, PeekOutcome};
use crate::os_process::linux::fd_walk::{close_listed, Closing};
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork};
use crate::signal::{Sent, Sig};

/// The cgroup id of the task `pidfd` names, or `None` where `PIDFD_GET_INFO` is answered as a kernel
/// without it (before 6.13, or a filter on this thread): `kernel`'s answer on `pidfd` ([`Kernel::pidfd_info`](crate::identity::Kernel::pidfd_info)).
/// An error is the ioctl's, such as `ESRCH` for a task already reaped, or the errno that refused the ask.
pub(crate) fn pidfd_cgroup_id(kernel: &dyn crate::identity::Kernel, pidfd: BorrowedFd<'_>) -> io::Result<Option<u64>> {
    use crate::identity::Support;

    #[cfg(test)]
    if let Some(errno) = super::fault::pidfd_info_fails(pidfd) {
        return Err(io::Error::from_raw_os_error(errno));
    }
    #[cfg(test)]
    if let Some(id) = super::fault::forced_pidfd_cgroup_id() {
        return Ok(Some(id));
    }
    match kernel.pidfd_info(pidfd) {
        Support::Present(read) => read.map(Some).map_err(io::Error::from),
        Support::Absent => Ok(None),
        Support::Refused(errno) => Err(errno.into()),
    }
}

/// What a read of a task's place said: whether it is in the subtree, or that `/proc` does not show it.
#[derive(Debug)]
pub(crate) enum ProcPlace {
    /// Whether the task is in the subtree.
    Names(bool),
    /// `/proc` does not show the task (e.g. `hidepid`); carries the read's error (see
    /// [`ReadOutcome::Hidden`](crate::identity::pid_file::ReadOutcome::Hidden)).
    Hidden(io::Error),
}

impl ProcPlace {
    /// Whether the task is in the subtree, for a caller that does not count a hidden task either way: a
    /// hidden one is the read's error, an [`Error::Io`].
    pub(crate) fn shown_inside(self) -> Result<bool, Error> {
        match self {
            ProcPlace::Names(inside) => Ok(inside),
            ProcPlace::Hidden(e) => Err(Error::Io(e)),
        }
    }

    /// Whether a root, which its handle holds unreaped, is in the subtree: a hidden root is counted
    /// inside, so its exit is waited for, even after it left its leaf. A root its pidfd places is never
    /// read from `/proc`, so it is never hidden; when one hides is the limit stated at
    /// [`Child::wait_tree`](crate::Child::wait_tree).
    pub(crate) fn root_inside(self) -> bool {
        match self {
            ProcPlace::Names(inside) => inside,
            ProcPlace::Hidden(e) => {
                log::debug!(
                    "the root's place is hidden by /proc ({report}); it is counted inside its leaf",
                    report = crate::error::Report(&e)
                );
                true
            }
        }
    }
}

/// Where `/proc/<pid>/cgroup` (its `0::` line) places `pid`, for the leaf at `leaf_path` (a unified-hierarchy path)
/// whose directory is `dir`: [`names_leaf`]'s answer, which says what `other_id` and `recorded` are.
///
/// Reads `pid`'s cgroup through `kernel`. A pid `/proc` does not show is [`ProcPlace::Hidden`]. A
/// refusal is an [`Error::Unsupported`](crate::error::Error::Unsupported); a pid that exited fails with
/// the read's own error; any other failure is an [`Error::Io`](crate::error::Error::Io) of the
/// [`Unreadable`](crate::identity::pid_file::Unreadable), which names the pid and its file.
pub(crate) fn proc_names(
    kernel: &dyn crate::identity::Kernel,
    leaf_path: &str,
    dir: Option<BorrowedFd<'_>>,
    pid: u32,
    recorded: impl FnOnce() -> Option<bool>,
    other_id: bool,
) -> Result<ProcPlace, Error> {
    use crate::identity::pid_file::ReadOutcome;

    let proc_dir = match crate::identity::proc_view_with(kernel) {
        crate::identity::ProcView::Same(dir) => dir,
        crate::identity::ProcView::Diverged => {
            return Err(Error::Io(io::Error::other(format!(
                "{}, so pid {pid}'s cgroup cannot be read",
                crate::identity::DIVERGED_REASON
            ))));
        }
        crate::identity::ProcView::Unassessable(why) => return Err(view_unreadable(pid, why)),
    };
    // The task's path, or the error of a `/proc` that hides the task.
    let read = || -> Result<Result<String, io::Error>, Error> {
        let text = match crate::identity::pid_file::read(kernel, &proc_dir, pid, "cgroup") {
            Ok(ReadOutcome::Read(bytes)) => crate::identity::utf8(bytes)?,
            Ok(ReadOutcome::Exited(e)) => return Err(Error::Io(e)),
            Ok(ReadOutcome::Hidden(e)) => return Ok(Err(e)),
            Ok(ReadOutcome::Refused(refusal)) => return Err(refusal.unsupported(format!("reading pid {pid}'s cgroup"))),
            Err(unreadable) => return Err(Error::Io(unreadable.into_io())),
        };
        let path = parse_v2_relative_path(&text)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no cgroup v2 `0::` line"))?;
        Ok(Ok(path.to_owned()))
    };
    names_leaf(read, leaf_path, dir, other_id, recorded)
}

/// What a look through a leaf's directory says of the leaf.
enum LeafPresence {
    Live,
    /// For good: a cgroup made at its path is another one.
    Removed,
    /// The look failed, or no directory is held.
    Unknown,
}

/// Looks for the `cgroup.events` of the leaf whose directory is `dir`: every live cgroup but the root has one, and
/// only `ENOENT` says it is not there.
fn leaf_presence(dir: Option<BorrowedFd<'_>>) -> LeafPresence {
    let Some(dir) = dir else {
        return LeafPresence::Unknown;
    };
    let opened = rustix::fs::openat(
        dir,
        "cgroup.events",
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    );
    match opened {
        Ok(_) => LeafPresence::Live,
        Err(rustix::io::Errno::NOENT) => LeafPresence::Removed,
        Err(_) => LeafPresence::Unknown,
    }
}

/// The error of reading `pid`'s cgroup through a `/proc` view that could not be established, `why`:
/// an [`Error::Unsupported`](crate::error::Error::Unsupported) naming the requirement when the view was
/// refused, as a refused cgroup read is; otherwise an [`Error::Io`](crate::error::Error::Io) of the view's
/// error's kind, with that error as its source.
fn view_unreadable(pid: u32, why: crate::identity::ViewUnreadable) -> Error {
    if let Some(refusal) = why.refusal() {
        return refusal.unsupported(format!("reading pid {pid}'s cgroup"));
    }
    let context = format!(
        "the /proc view could not be established, so pid {pid}'s cgroup cannot be read: {}",
        why.reason
    );
    Error::Io(crate::error::io_context_or_other(context, why.source))
}

/// What `/proc/<pid>/cgroup` prints after the path of a removed cgroup.
const DELETED: &str = " (deleted)";

/// Whether a task is in the leaf at `leaf_path` or under it, by the path `read` gives (`/proc/<pid>/cgroup`'s, or the
/// error of a `/proc` that hides the task) and a look at the leaf through `dir`. L is `leaf_path`; a plain path has no
/// [`DELETED`] after it, which the kernel prints after a removed cgroup's.
///
/// | first path           | the leaf | second path                      | the task                                       |
/// | -------------------- | -------- | -------------------------------- | ---------------------------------------------- |
/// | not L's nor under it | -        | -                                | outside                                        |
/// | `L/x (deleted)`      | -        | -                                | inside                                         |
/// | `L (deleted)`        | -        | -                                | outside if `other_id`, else as `recorded`      |
/// | plain, L or under it | live     | -                                | inside                                         |
/// | plain, L or under it | unknown  | -                                | inside, but outside if L itself and `other_id` |
/// | plain, L or under it | removed  | plain, L or under it             | outside                                        |
/// | plain, L or under it | removed  | `L (deleted)` or `L/x (deleted)` | inside                                         |
/// | plain, L or under it | removed  | any other                        | outside                                        |
///
/// A read that fails or is hidden, the first or the second, is the answer.
///
/// - **Live:** the leaf was there when the path was read. `other_id`, that the task's pidfd gave a cgroup id other
///   than the leaf's, was read before the path, and the task may have moved up into the leaf since.
/// - **Removed:** whether the first path was the leaf's or that of a cgroup made in its place is not known. The second
///   is read after the removal, so a plain one is a cgroup made in the leaf's place. The kernel removes no cgroup that
///   holds a live task, so a task in a removed one has exited.
/// - **`L (deleted)` at first:** the removed leaf, or a live cgroup of that name beside it, which `/proc` prints alike.
///   `recorded` is the task's place just before the leaf's removal ([`PlacedAtRemoval`]); without one it is an error.
///
/// A live cgroup under the leaf may have the suffix in its own name too, and is under the leaf either way. A live
/// cgroup so named that the second path gives is taken for a removed one.
fn names_leaf(
    read: impl Fn() -> Result<Result<String, io::Error>, Error>,
    leaf_path: &str,
    dir: Option<BorrowedFd<'_>>,
    other_id: bool,
    recorded: impl FnOnce() -> Option<bool>,
) -> Result<ProcPlace, Error> {
    let of_leaf = |path: &str| is_at_or_under(path.strip_suffix(DELETED).unwrap_or(path), leaf_path);
    let path = match read()? {
        Ok(path) => path,
        Err(hidden) => return Ok(ProcPlace::Hidden(hidden)),
    };
    let inside = if !of_leaf(&path) {
        false
    } else if path.strip_suffix(DELETED) == Some(leaf_path) {
        !other_id
            && recorded().ok_or_else(|| {
                Error::Io(io::Error::other(format!(
                    "{path} is either the removed leaf or a live cgroup of that name, and the task's place was not \
                     recorded before the leaf's removal"
                )))
            })?
    } else if path.ends_with(DELETED) {
        true
    } else {
        match leaf_presence(dir) {
            LeafPresence::Live => true,
            LeafPresence::Unknown => !(other_id && path == leaf_path),
            LeafPresence::Removed => match read()? {
                Ok(path) => of_leaf(&path) && path.ends_with(DELETED),
                Err(hidden) => return Ok(ProcPlace::Hidden(hidden)),
            },
        }
    };
    Ok(ProcPlace::Names(inside))
}

/// Where a leaf's watched elevation front was just before the leaf's last `rmdir`, by pid (see
/// `CgroupLeaf::watch_front`), shared by the leaf and its subtrees.
#[derive(Debug, Clone, Default)]
pub(crate) struct PlacedAtRemoval(Arc<std::sync::Mutex<Option<(u32, bool)>>>);

impl PlacedAtRemoval {
    pub(crate) fn record(&self, pid: u32, inside: bool) {
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((pid, inside));
    }

    pub(crate) fn clear(&self) {
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Whether `pid` was recorded inside the leaf; `None` without a record for it.
    pub(crate) fn of(&self, pid: u32) -> Option<bool> {
        match *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
            Some((recorded, inside)) if recorded == pid => Some(inside),
            _ => None,
        }
    }
}

/// A leaf's subtree, captured while the leaf exists, so a task can be placed in it even once the
/// leaf is removed: the leaf's own cgroup id (`None` if unreadable: tasks are then placed through
/// `/proc`), its directory, its unified-hierarchy path, the ids of the cgroups known to be under it
/// (see [`Swept`](super::Swept)), its front's place before its removal, whether a kill through
/// it has landed or it is gone (the leaf's own record).
#[derive(Debug)]
pub(crate) struct Subtree {
    leaf_id: Option<u64>,
    dir: Option<Arc<OwnedFd>>,
    path: Option<String>,
    swept: super::Swept,
    placed: PlacedAtRemoval,
    killed: Arc<KillRecord>,
}

impl Subtree {
    pub(crate) fn new(
        leaf_id: Option<u64>,
        dir: Option<Arc<OwnedFd>>,
        path: Option<String>,
        swept: super::Swept,
        placed: PlacedAtRemoval,
        killed: Arc<KillRecord>,
    ) -> Subtree {
        Subtree {
            leaf_id,
            dir,
            path,
            swept,
            placed,
            killed,
        }
    }

    /// Whether the task `pid`, which `pidfd` names when there is one, is in this subtree. A task
    /// keeps its cgroup until it is freed, so a killed task on its way out, or a zombie, still has
    /// the leaf's id, and a task moved out has its new cgroup's. Where the kernel gives a pidfd's
    /// cgroup id (6.13+) and the leaf's own id is known, the task is in the subtree if that id is the
    /// leaf's, or one known to be under it, or one a walk of the leaf's descendants finds;
    /// outside if the walk finds it nowhere (see [`walk_places`](Self::walk_places)). Otherwise,
    /// before 6.13 or when the walk cannot tell, by `/proc/<pid>/cgroup`'s path and whether the leaf
    /// is still there after it was read ([`names_leaf`]). Every read is the compound, decided by its
    /// own answers (the ioctl, then `/proc` where it did not place): nothing an earlier read answered is
    /// kept. A subtree with no unified-hierarchy path (a test leaf) holds
    /// nothing that read would place.
    ///
    /// Reads `/proc` through `kernel`, the spawn's, which the caller lends: a subtree outlives the leaf
    /// it was taken from and holds none. A task `/proc` does not show is [`ProcPlace::Hidden`].
    pub(crate) fn holds(
        &self,
        kernel: &dyn crate::identity::Kernel,
        pid: u32,
        pidfd: Option<BorrowedFd<'_>>,
    ) -> Result<ProcPlace, Error> {
        self.holds_seen(kernel, pid, pidfd, None).map(|(place, _)| place)
    }

    /// [`holds`](Self::holds), asked with `child`'s pid and pidfd, through `child`'s kernel. A child with
    /// no pid cannot be placed: it has no number to ask `/proc` with.
    pub(crate) fn place(&self, child: &crate::child::owned::OwnedChild) -> Result<ProcPlace, Error> {
        match child.pid() {
            Some(pid) => self.holds(child.kernel(), pid, child.pidfd()),
            None => Err(Error::Io(io::Error::other(
                "the child's pid is not known, so it cannot be placed",
            ))),
        }
    }

    /// [`holds`](Self::holds), also giving the cgroup id that placed the task (the leaf's, a known
    /// one, one the walk found under the leaf, or `seen`; `None` where `/proc` placed it or it is
    /// outside), and told `seen`, the id the task had when an id placed it in this subtree: a task
    /// still in that cgroup is where it was, so no walk of the leaf's descendants is made for it, and
    /// the leaf's own id is not needed. Where the leaf's id is unknown, the pidfd route answers only
    /// from `seen` or a known id, and `/proc` places any other task. An ask the kernel refuses (a filter
    /// on this thread) is placed by `/proc` in the same read, whether or not the leaf's id is known; an
    /// `ESRCH` from the pidfd is the task's exit and is returned. A refusal of the `/proc` read is
    /// returned as it is ([`Error::Unsupported`]): the read of a cgroup that is not the leaf's adds no context to it.
    pub(crate) fn holds_seen(
        &self,
        kernel: &dyn crate::identity::Kernel,
        pid: u32,
        pidfd: Option<BorrowedFd<'_>>,
        seen: Option<u64>,
    ) -> Result<(ProcPlace, Option<u64>), Error> {
        let mut elsewhere = false;
        let id = match pidfd {
            Some(pidfd) if self.leaf_id.is_some() || seen.is_some() || !self.swept.is_empty() => {
                match pidfd_cgroup_id(kernel, pidfd) {
                    Ok(id) => id,
                    // A refused ask places by `/proc` in this read, whether or not the leaf's id is
                    // known. `ESRCH` is the task's exit, which the caller reads.
                    Err(e) if e.raw_os_error() != Some(libc::ESRCH) => {
                        log::debug!(
                            "the cgroup id of pid {pid} could not be read ({report}), so it is placed through /proc",
                            report = crate::error::Report(&e)
                        );
                        None
                    }
                    Err(e) => return Err(Error::Io(e)),
                }
            }
            _ => None,
        };
        if let Some(id) = id {
            if self.leaf_id == Some(id) || self.swept.holds(id) || seen == Some(id) {
                return Ok((ProcPlace::Names(true), Some(id)));
            }
            if self.leaf_id.is_some() {
                if let Some(under) = self.walk_places(id) {
                    return Ok((ProcPlace::Names(under), under.then_some(id)));
                }
                elsewhere = true;
            }
        }
        let Some(path) = &self.path else {
            return Ok((ProcPlace::Names(false), None));
        };
        let unread_elsewhere = |e| {
            crate::error::io_context(
                format!(
                    "pid {pid} is in another cgroup than its leaf, maybe one under it, and that cgroup's path cannot \
                     be read"
                ),
                e,
            )
        };
        let dir = self.dir.as_ref().map(|dir| dir.as_fd());
        match proc_names(kernel, path, dir, pid, || self.placed.of(pid), elsewhere) {
            Ok(ProcPlace::Hidden(e)) if elsewhere => Ok((ProcPlace::Hidden(unread_elsewhere(e)), None)),
            Ok(place) => Ok((place, None)),
            Err(Error::Io(e)) if elsewhere => Err(Error::Io(unread_elsewhere(e))),
            Err(other) => Err(other),
        }
    }

    /// Whether the cgroup `id`, not the leaf's own, is under the leaf, by a walk of the leaf's
    /// descendants (see [`find_descendant`](super::find_descendant)). `None` when the walk cannot
    /// tell: the leaf cannot be read or is removed, a cgroup under it cannot be listed, or one is
    /// removed but not yet freed, which no walk lists. The last is read after the walk: a cgroup
    /// the task is in stays, live or dying, until the task is freed, so one under the leaf that the
    /// walk missed is dying by then.
    fn walk_places(&self, id: u64) -> Option<bool> {
        let dir = self.dir.as_ref()?;
        match super::find_descendant(dir.as_fd(), id) {
            super::Walked::Found => Some(true),
            super::Walked::Absent => match self.dying() {
                Ok(Some(0)) => Some(false),
                Ok(dying) => {
                    log::debug!(
                        "the cgroups under a leaf were all walked without finding cgroup {id}, but {} are removed \
                         and not yet freed, so it is not shown to be outside",
                        dying.map_or("an unknown number".to_owned(), |n| n.to_string())
                    );
                    None
                }
                Err(e) => {
                    log::debug!(
                        "the cgroups under a leaf were all walked without finding cgroup {id}, but its cgroup.stat \
                         cannot be read ({report}), so it is not shown to be outside",
                        report = crate::error::Report(&e)
                    );
                    None
                }
            },
            super::Walked::Unknown(e) => {
                log::debug!(
                    "the cgroups under a leaf could not all be walked ({report})",
                    report = crate::error::Report(&e)
                );
                None
            }
        }
    }

    /// How many cgroups under the leaf are removed but not yet freed, by its `cgroup.stat`; `None`
    /// if that holds no such count. An error if the file cannot be read, as once the leaf is
    /// removed.
    fn dying(&self) -> io::Result<Option<u64>> {
        let dir = self
            .dir
            .as_ref()
            .ok_or_else(|| io::Error::other("the subtree holds no leaf directory"))?;
        let file = rustix::fs::openat(
            dir.as_fd(),
            "cgroup.stat",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let text = io::read_to_string(std::fs::File::from(file))?;
        Ok(dying_in(&text))
    }

    /// Whether a kill through the leaf landed and reached the task `pid` (see [`holds`](Self::holds)),
    /// or the leaf is gone and the task is still placed in it, which only an exiting task is
    /// ([`KillRecord`]): only then does the task's exit follow, so only then may it be waited
    /// for. `seen` is as in
    /// [`holds_seen`](Self::holds_seen): the pidfd route answers from it when the leaf's id is
    /// unknown. `holds` alone says where the task is; this adds that the kill landed or the leaf is
    /// gone. It reads `false` for a live leaf whose kill did not land and for a task that left the
    /// leaf, so a caller cannot tell them apart.
    pub(crate) fn reached_by(
        &self,
        kernel: &dyn crate::identity::Kernel,
        pid: u32,
        pidfd: Option<BorrowedFd<'_>>,
        seen: Option<u64>,
    ) -> Result<ProcPlace, Error> {
        if !self.killed.landed() {
            return Ok(ProcPlace::Names(false));
        }
        self.holds_seen(kernel, pid, pidfd, seen).map(|(place, _)| place)
    }
}

impl Reach for Subtree {
    /// [`Subtree::reached_by`], asked with the child's pid and pidfd, through the child's kernel. A
    /// child with no pid cannot be placed: it has no number to ask `/proc` with, so whether the kill
    /// reached it is not known; nor can a hidden one ([`ProcPlace::shown_inside`]).
    fn reached(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, Error> {
        match child.pid() {
            Some(pid) => self
                .reached_by(child.kernel(), pid, child.pidfd(), None)
                .and_then(ProcPlace::shown_inside),
            None => Err(Error::Io(io::Error::other(
                "the child's pid is not known, so it cannot be placed",
            ))),
        }
    }

    /// [`Subtree::place`], with a hidden child the read's error ([`ProcPlace::shown_inside`]).
    fn would_reach(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, Error> {
        self.place(child).and_then(ProcPlace::shown_inside)
    }
}

/// `nr_dying_descendants` in a `cgroup.stat`'s `text`.
fn dying_in(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("nr_dying_descendants ")?.trim().parse::<u64>().ok())
}

/// The task a placement check is for (see [`front_placement`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskKind {
    /// An elevation front: not dumpable, so `/proc` must show a process this one may not trace. Checked
    /// on a forked non-dumpable probe ([`probe_placement`]).
    Front,
    /// A leaf's root, before any child exists. Checked on this process: `/proc` shows a process its own
    /// cgroup whatever its mount options, and `PIDFD_GET_INFO` answers on its own pidfd as on a child's.
    /// The check answers for the host, not for the root, which can become non-dumpable at its `exec` (a
    /// setuid program); a root `/proc` hides after the drain is [`wait_tree`](crate::Child::wait_tree)'s
    /// case.
    Root,
}

/// The words a `kind` check's errors use.
impl TaskKind {
    fn op(self) -> &'static str {
        match self {
            TaskKind::Front => "contain() on an elevated command",
            TaskKind::Root => "a cgroup leaf",
        }
    }

    fn consequence(self) -> &'static str {
        match self {
            TaskKind::Front => {
                "cosca could not tell whether a cgroup kill reached the elevated front, so the spawn is refused \
                 before anything is spawned"
            }
            TaskKind::Root => "cosca could not tell whether a task is in a cgroup leaf, so this host offers none",
        }
    }

    fn leaf(self) -> &'static str {
        match self {
            TaskKind::Front => "the cgroup id of the elevated front's leaf",
            TaskKind::Root => "the cgroup id of a new leaf",
        }
    }

    fn checking(self) -> &'static str {
        match self {
            TaskKind::Front => "probing whether /proc shows the cgroup of a process this one may not trace",
            TaskKind::Root => "reading this process's own cgroup through /proc",
        }
    }

    fn hidden(self) -> &'static str {
        match self {
            TaskKind::Front => {
                "/proc hides the cgroup of a process this one may not trace, as a hidepid /proc does: it would \
                 hide the elevated front's too"
            }
            TaskKind::Root => "/proc hides this process's own cgroup",
        }
    }
}

/// Whether this host can place a task of `kind` in a leaf, decided before that task exists: an
/// elevation front after a cgroup kill, before any front is spawned; a leaf's root, before the leaf is
/// offered. Placement is one compound mechanism: by a pidfd's cgroup id (`PIDFD_GET_INFO`, Linux 6.13
/// and later) first, and where that ask is not answered present, by `/proc/<pid>/cgroup`. Each is asked
/// once, whatever an earlier ask answered.
///
/// - **Front:** the probe ([`probe_placement`]) is a non-dumpable child, since `hidepid` hides such a
///   process as it hides a root `sudo` front. The kernel is asked on its pidfd. The probe needs no
///   `/proc` where the ask is answered present: a `/proc` that does not open refuses the spawn only
///   where it is not. Where `/proc` is read, an `openat2` of the probe that is a
///   [`Refusal`](crate::identity::Refusal) (the child's open of its `/proc/self/fd`, or its cgroup
///   read) is `Unsupported` naming it, with the refusing errno as its source. The probe's fork also
///   needs a free descriptor number for the child's pidfd, beyond the `/proc` handle and the socket's
///   two ends: with none, the check is `Io` (`EMFILE`), before anything runs.
/// - **Root:** this process is placed ([`own_placement`]): the kernel is asked on a `pidfd_open` of it,
///   or, where that is refused, on a forked probe's pidfd.
///
/// Present places; absent (answered as a kernel without `PIDFD_GET_INFO`: before 6.13, or a filter on
/// this thread) or refused (`EPERM`, `EACCES`: a filter on this thread) reads `/proc`, and a `/proc`
/// that places is the placement. The leaf's id is read first. Every failure, the id's included, is
/// [`refusal`]'s to class.
///
/// Nothing it learnt is kept: each later read of a task's place is the compound again, decided by its
/// own answers (see [`Subtree::holds`]).
pub(crate) fn front_placement(
    kernel: &crate::identity::SpawnKernel,
    leaf_id: impl FnOnce() -> io::Result<u64>,
    kind: TaskKind,
) -> Result<(), CheckFailure> {
    leaf_id()
        .map(drop)
        .map_err(Unplaced::LeafId)
        .and_then(|()| match kind {
            TaskKind::Front => probe_placement(kernel),
            TaskKind::Root => own_placement(kernel),
        })
        .map_err(|why| refusal(kind, why))
}

/// Why a placement check ([`front_placement`]) placed nothing, as [`refusal`] classed it.
#[derive(Debug)]
pub(crate) enum CheckFailure {
    /// The host cannot place a task this way: an [`Error::Unsupported`] naming why. No leaf is
    /// offered, or an elevated `contain()` is refused.
    HostCannot(Error),
    /// The check did not answer: an [`Error::Io`]. The spawn fails.
    Failed(Error),
}

impl CheckFailure {
    /// The error either way.
    pub(crate) fn into_error(self) -> Error {
        match self {
            CheckFailure::HostCannot(e) | CheckFailure::Failed(e) => e,
        }
    }
}

/// The refusal of an elevated `contain()` on a host where a new leaf's own check found no task can be
/// placed (`found`, its [`CheckFailure::HostCannot`] error): the front could not be placed either.
pub(crate) fn front_refused(found: Error) -> Error {
    Error::Unsupported {
        op: TaskKind::Front.op().into(),
        platform: "linux",
        detail: format!(
            "this host cannot place a task in a cgroup leaf. {}",
            TaskKind::Front.consequence()
        ),
        source: Some(Arc::new(found)),
    }
}

/// What the ask for `PIDFD_GET_INFO` answered, when `/proc` was read in its place.
#[derive(Debug, Clone)]
enum InfoAnswer {
    /// Answered as a kernel without it (before Linux 6.13, or a filter on this thread).
    Absent,
    /// Refused with this errno: whether the kernel has it is not known.
    Refused(rustix::io::Errno),
}

impl InfoAnswer {
    /// How a refusal names the answer that sent the check to `/proc`.
    fn said(&self) -> String {
        match self {
            InfoAnswer::Absent => "PIDFD_GET_INFO was answered as a kernel without it (before Linux 6.13, or a \
                                   filter on this thread)"
                .to_owned(),
            InfoAnswer::Refused(errno) => {
                format!("PIDFD_GET_INFO was refused ({})", io::Error::from(*errno))
            }
        }
    }

    /// What the error says of a `kind` check that failed after this answer.
    fn checking(&self, kind: TaskKind) -> String {
        match self {
            InfoAnswer::Absent => kind.checking().to_owned(),
            InfoAnswer::Refused(_) => format!("{}, after {}", kind.checking(), self.said()),
        }
    }
}

/// Why [`probe_placement`] or [`own_placement`] could not place.
#[derive(Debug)]
enum Unplaced {
    /// The leaf's id could not be read (`name_to_handle_at`, or a handle that is not a cgroup's).
    LeafId(io::Error),
    /// A step of the check's own failed before `/proc` was read in the ask's place.
    Unasked(OwnStep, io::Error),
    /// `/proc` did not place after the ask answered as given.
    Proc(InfoAnswer, Unreadable),
}

/// A step of a placement check's own, which [`Unplaced::Unasked`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnStep {
    /// The `pidfd_open` of this process.
    OpenPidfd,
    /// The move of that pidfd above stdio.
    MovePidfd,
    /// The probe's fork ([`fork_probe`]).
    ForkProbe,
    /// The end of a probe that was only asked on.
    EndProbe,
}

impl OwnStep {
    /// The step, as an error names it.
    fn named(self) -> &'static str {
        match self {
            OwnStep::OpenPidfd => "opening a pidfd of this process",
            OwnStep::MovePidfd => "moving a pidfd of this process above stdio",
            OwnStep::ForkProbe => "forking the placement probe (its socket, its clone, or a move above stdio)",
            OwnStep::EndProbe => "ending the placement probe",
        }
    }
}

/// The errnos a policy (a seccomp filter, an LSM) or a kernel without the call answers a step of the
/// check's own with.
const REFUSING: [i32; 4] = [libc::ENOSYS, libc::EPERM, libc::EACCES, libc::EOPNOTSUPP];

/// The one classifier of a `kind` check's failure `why`, for Root and Front alike.
///
/// - The check's own steps ([`Unplaced::LeafId`], [`Unplaced::Unasked`]) by their first OS code: a
///   [`PASSING`] errno is `Failed`; a [`REFUSING`] one, or none (a handle that is not a cgroup's), is
///   `HostCannot`; any other is `Failed`, with no assertion: the errno alone cannot tell cosca's own
///   broken argument (`EBADF`, `ECHILD`, `EINVAL`) from a host state (`EOVERFLOW`, `ESTALE`).
/// - A `/proc` that hides the task, a refused read and an outer namespace's view are `HostCannot`.
/// - Any other `/proc` failure is `Failed` with a [`PASSING`] errno, else `HostCannot`; a probe's child
///   that ended before it reported is `Failed` only for a signal it did not raise on itself
///   ([`SELF_RAISED_SIGNALS`]), as from the OOM killer or a supervisor, which ends one probe.
///
/// In a process whose children are reaped elsewhere (`SIGCHLD` set to `SIG_IGN`, a `waitpid(-1, …)`
/// reaper), a probe killed from outside is read as a host that cannot place: no leaf this time.
fn refusal(kind: TaskKind, why: Unplaced) -> CheckFailure {
    let (asked, why) = match why {
        Unplaced::LeafId(e) => {
            return own_step(
                e,
                kind.leaf(),
                kind,
                "this host gives no cgroup's id by name_to_handle_at, as a kernel without CONFIG_FHANDLE, a \
                 filesystem without export operations or a policy refuses it",
            )
        }
        Unplaced::Unasked(step, e) => {
            return own_step(
                e,
                step.named(),
                kind,
                &format!("the check could not run its own step, {}", step.named()),
            )
        }
        Unplaced::Proc(asked, why) => (asked, why),
    };
    let failed =
        |cause: Error| CheckFailure::Failed(Error::Io(crate::error::io_context_over(asked.checking(kind), cause)));
    let host = |why: String, cause: Option<Arc<Error>>| {
        CheckFailure::HostCannot(unplaceable(kind, format!("{}, and {why}", asked.said()), cause))
    };
    match why {
        Unreadable::Hidden(e) => host(kind.hidden().to_owned(), Some(Error::io_cause(e))),
        Unreadable::Refused(refusal) => host(refusal.requirement().to_owned(), Some(Arc::new(refusal.cause()))),
        Unreadable::Diverged => host(
            format!(
                "{}, so no process's cgroup can be read by its pid",
                crate::identity::DIVERGED_REASON
            ),
            None,
        ),
        Unreadable::View(view) if passing(&view) => failed(Error::Io(io::Error::other(view))),
        Unreadable::View(view) => host(
            format!("this process's /proc view could not be established ({})", view.reason),
            view.source.map(Error::io_cause),
        ),
        Unreadable::Read(unreadable) if passing(&unreadable) => failed(unreadable.into_cause()),
        Unreadable::Read(unreadable) => host(
            "a task's cgroup could not be read through /proc".to_owned(),
            Some(Arc::new(unreadable.into_cause())),
        ),
        Unreadable::Setup(e) if passing(&e) => failed(Error::Io(e)),
        Unreadable::Setup(e) => host(
            "the probe's child could not set up its descriptors".to_owned(),
            Some(Error::io_cause(e)),
        ),
        Unreadable::Gone(ProbeEnd::Signal(signo), e) if !SELF_RAISED_SIGNALS.contains(&signo) => failed(Error::Io(e)),
        Unreadable::Gone(ProbeEnd::Signal(_) | ProbeEnd::Exit(_) | ProbeEnd::Elsewhere, e) => host(
            "the probe's child ended without reporting".to_owned(),
            Some(Error::io_cause(e)),
        ),
        Unreadable::Probe(e) if passing(&e) => failed(Error::Io(e)),
        Unreadable::Probe(e) => host("the probe's own protocol failed".to_owned(), Some(Error::io_cause(e))),
    }
}

/// The class of `e`, the failure of a step of the `kind` check's own (see [`refusal`]): `Failed` under
/// `failing` (what the step was doing), `HostCannot` saying `host`.
fn own_step(e: io::Error, failing: &str, kind: TaskKind, host: &str) -> CheckFailure {
    let failed = |e| CheckFailure::Failed(Error::Io(crate::error::io_context(failing, e)));
    match crate::error::first_os_code(&e) {
        Some(code) if !REFUSING.contains(&code) => failed(e),
        _ => CheckFailure::HostCannot(unplaceable(kind, host.to_owned(), Some(Error::io_cause(e)))),
    }
}

/// The errnos of a passing failure, which a later try may not meet: a shortage of descriptors, memory
/// or buffers, an I/O error, or an interrupted or would-block call.
const PASSING: [i32; 7] = [
    libc::EMFILE,
    libc::ENFILE,
    libc::ENOMEM,
    libc::ENOBUFS,
    libc::EIO,
    libc::EINTR,
    libc::EAGAIN,
];

/// Whether `failure`'s first OS code is [`PASSING`]. A failure with no OS code is not.
fn passing(failure: &(dyn std::error::Error + 'static)) -> bool {
    crate::error::first_os_code(failure).is_some_and(|code| PASSING.contains(&code))
}

/// The `kind` check's refusal for `why`, caused by `cause`, if there was one.
fn unplaceable(kind: TaskKind, why: String, cause: Option<Arc<Error>>) -> Error {
    Error::Unsupported {
        op: kind.op().into(),
        platform: "linux",
        detail: format!("{why}. {}", kind.consequence()),
        source: cause,
    }
}

/// Why `/proc` could not place, in [`probe_placement`] or [`own_placement`]; [`refusal`] classifies it.
#[derive(Debug)]
enum Unreadable {
    /// `/proc` hid it.
    Hidden(io::Error),
    /// A read or an open of the probe, or of this process's `/proc` view, was refused
    /// ([`Refusal`](crate::identity::Refusal)): the probe's child could not open its `/proc/self/fd`,
    /// the read of a cgroup was refused (`EPERM` with `self/stat` refused too), or a file that
    /// establishes the view was.
    Refused(crate::identity::Refusal),
    /// This process's `/proc` is an outer pid namespace's.
    Diverged,
    /// This process's `/proc` view could not be established, and no refusal is why.
    View(crate::identity::ViewUnreadable),
    /// The cgroup read failed, and says nothing about whether `/proc` hides the task
    /// ([`pid_file::Unreadable`](crate::identity::pid_file::Unreadable), whole, with its peer).
    Read(crate::identity::pid_file::Unreadable),
    /// The probe's child could not open its `/proc/self/fd`, or walk it, for a reason that is no
    /// refusal: the errno it reported, under what its end says.
    Setup(io::Error),
    /// The probe's child ended before it reported, or before its read was confirmed, and `end` says how
    /// ([`describe_end`] words, in the error).
    Gone(ProbeEnd, io::Error),
    /// The check's own protocol failed, with the probe's child or in a cgroup read no live task gives.
    Probe(io::Error),
}

/// The probe child's exit status once its parent sent it the release byte.
const RELEASED: i32 = 0;
/// The probe child's exit status when it was not released: its socket closed or failed with no
/// byte, its descriptors could not be set up, its report could not be sent, or its parent was gone.
const ABANDONED: i32 = 1;
/// The length of the report of a probe child whose descriptor setup failed, instead of the ready
/// report (whose first byte, `PR_GET_DUMPABLE`'s, is at most 2): the failed step's
/// [`SetupStep::tag`], then the errno as a native-endian `i32`. The child then exits [`ABANDONED`].
/// It is also the longest report the probe reads.
const SETUP_FAILED_LEN: usize = 5;

/// A step of the probe child's descriptor setup ([`keep_only_own`]) whose failure it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetupStep {
    /// The open of its `/proc/self/fd`.
    OpenFdDir,
    /// The walk of that directory ([`close_listed`]), where `close_range` is refused.
    Walk,
}

impl SetupStep {
    /// The first byte of this step's failure report: above any first byte of the ready report.
    fn tag(self) -> u8 {
        match self {
            SetupStep::OpenFdDir => 0xFF,
            SetupStep::Walk => 0xFE,
        }
    }

    /// The step whose [`tag`](Self::tag) `byte` is, if any.
    fn tagged(byte: u8) -> Option<SetupStep> {
        [SetupStep::OpenFdDir, SetupStep::Walk]
            .into_iter()
            .find(|step| step.tag() == byte)
    }
}

/// A forked probe child (see [`fork_probe`]). Dropped without [`end`](Self::end), as by an unwind,
/// it is ended all the same: no probe process outlives it.
struct Probe {
    /// The child's pid, for what is said of it.
    pid: libc::pid_t,
    /// The child, over the pidfd the fork made, which names it for good: its kill, its look and its
    /// reap go through it.
    child: OwnedChild,
    /// The parent's end of the one socket between them. The child reports on it whether it is
    /// dumpable and its parent-death signal, a byte each; its end closes when it exits. The child
    /// exits by itself once it reads a byte from it, or once it closes, so a failed kill still ends
    /// it ([`release_probe`]). `None` once the probe is ended.
    channel: Option<std::os::unix::net::UnixStream>,
}

impl Probe {
    /// The parent's end of the socket.
    fn channel(&self) -> &std::os::unix::net::UnixStream {
        self.channel.as_ref().expect("a probe is not ended while it is read")
    }

    /// Kills the child, releases it and reaps it (see [`kill_and_reap`]).
    fn end(mut self) -> io::Result<ProbeEnd> {
        let channel = self.channel.take().expect("a probe is ended once");
        kill_and_reap(self.pid, &self.child, channel)
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let Some(channel) = self.channel.take() else {
            return;
        };
        if let Err(e) = kill_and_reap(self.pid, &self.child, channel) {
            warn_unreaped(self.pid, &e);
        }
    }
}

/// Warns that the probe's child `pid` was left unreaped, as `e`, its end's error, says.
fn warn_unreaped(pid: libc::pid_t, e: &io::Error) {
    log::warn!(
        "containment::cgroup: the placement probe's child {pid} could not be reaped ({report})",
        report = crate::error::Report(e)
    );
}

/// Forks the probe child of `parent`, this process's pid as recorded before the fork. The child
/// keeps only its end of the socket, where it is, is made non-dumpable (`dumpable`: left so, for a
/// test), reports `PR_GET_DUMPABLE` and `PR_GET_PDEATHSIG` on it, and waits to be killed or
/// released. It dies with its parent: `PR_SET_PDEATHSIG` is set before it reports, and a parent
/// that died before that took effect is no longer `parent`, so the child exits instead. `proc` is
/// this process's `/proc`, through which the child lists its descriptors where `close_range` is
/// refused; with none, the child closes them by `close_range` alone ([`keep_only_own`]). The child's
/// pidfd comes from the fork ([`fork_with_pidfd`]), so it names the probe for good; a fork that cannot
/// make one is the fork's errno. The child's box owns `kernel`.
fn fork_probe(
    proc: Option<&crate::identity::ProcDir>,
    parent: libc::pid_t,
    dumpable: bool,
    kernel: crate::identity::SpawnKernel,
) -> io::Result<Probe> {
    use std::os::fd::AsRawFd;

    // Under the spawn lock, so no other fork of cosca's copies the child's end; a later probe child
    // copies this parent end and closes it first.
    let guard = crate::child::spawn::spawn_lock();
    let (channel, child_end) = std::os::unix::net::UnixStream::pair()?;
    // Off the std slots, as the pidfd below: a logger's write to stderr would land in the socket. A
    // move that fails is the error, before anything is forked.
    let off_stdio = |end: std::os::unix::net::UnixStream| {
        crate::above_stdio::above_stdio(std::os::fd::OwnedFd::from(end)).map(std::os::unix::net::UnixStream::from)
    };
    let channel = off_stdio(channel)?;
    let child_end = off_stdio(child_end)?;
    let ends = Ends {
        child: child_end.as_raw_fd(),
        parent: channel.as_raw_fd(),
    };
    // SAFETY: this thread holds `spawn_lock`, and the child makes only async-signal-safe calls and
    // never returns into Rust.
    let forked = unsafe { fork_with_pidfd(CloneKind::Plain) }.map_err(io::Error::from_raw_os_error)?;
    let new = match forked {
        // SAFETY: this is the forked child.
        Fork::Child => unsafe { probe_child(proc, parent, dumpable, ends) },
        Fork::Parent(new) => new,
    };
    drop(child_end);
    drop(guard);
    // Off a closed std slot (the clone takes the lowest free number): the ask on it logs, and a
    // logger's write to stderr would land on it. One that cannot be moved ends the probe through it.
    let (pidfd, moved) = match crate::above_stdio::above_stdio_keeping(new.pidfd) {
        Ok(pidfd) => (pidfd, Ok(())),
        Err((e, pidfd)) => (pidfd, Err(e)),
    };
    let probe = Probe {
        pid: new.pid,
        child: OwnedChild::over_pidfd(
            kernel,
            Some(u32::try_from(new.pid).expect("a forked child's pid is positive")),
            pidfd,
            None,
        ),
        channel: Some(channel),
    };
    moved?;
    Ok(probe)
}

/// The two ends of the probe's socket, as the forked child sees them.
#[derive(Clone, Copy)]
struct Ends {
    /// The child's end.
    child: libc::c_int,
    /// The parent's end.
    parent: libc::c_int,
}

/// The probe child's body (see [`fork_probe`]): keeps only `ends.child` ([`keep_only_own`]),
/// reports, and waits for the release byte or the socket's close.
///
/// # Safety
///
/// Called only in the child of [`fork_with_pidfd`], and bound by its contract: raw system calls only.
unsafe fn probe_child(proc: Option<&crate::identity::ProcDir>, parent: libc::pid_t, dumpable: bool, ends: Ends) -> ! {
    // SAFETY: async-signal-safe calls in the forked child.
    unsafe {
        if !keep_only_own(proc, ends) {
            libc::_exit(ABANDONED);
        }
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        if libc::getppid() != parent {
            libc::_exit(ABANDONED);
        }
        if !dumpable {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
        // What the parent checks: this child is not dumpable, as a front is not, and dies with
        // its parent.
        let mut pdeathsig: libc::c_int = 0;
        libc::prctl(libc::PR_GET_PDEATHSIG, (&raw mut pdeathsig) as libc::c_ulong, 0, 0, 0);
        let report = [libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) as u8, pdeathsig as u8];
        // A report not sent whole leaves the parent waiting for it: exiting closes this end, which it
        // reads as the end of the report.
        let written = loop {
            let n = libc::write(ends.child, report.as_ptr().cast(), report.len());
            if n < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break n;
        };
        if written != report.len() as isize {
            libc::_exit(ABANDONED);
        }
        let mut byte = 0u8;
        let read = loop {
            let n = libc::read(ends.child, (&raw mut byte).cast(), 1);
            if n < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break n;
        };
        libc::_exit(if read == 1 { RELEASED } else { ABANDONED });
    }
}

/// Closes every descriptor of this forked child but `ends.child`, which stays where it is. A fork
/// copies every descriptor of the process, another probe's parent end included, which would
/// otherwise stay open as long as this child. `close_range` (Linux 5.9), then a walk of its
/// `/proc/self/fd` ([`close_listed`]) only if a range failed: each works where the other is refused
/// (a kernel before 5.9 or a filter on `close_range`; a filter on `openat2` or `getdents64`). Needs
/// no descriptor beyond the ones the parent holds: the parent's end is closed first, which leaves
/// the walk's directory a free number. That directory is opened before any range is closed, which may close the `/proc` handle it opens
/// through, and no range closes it: a range that fails after another succeeded leaves the walk its
/// directory. `false` if the directory cannot be opened or the walk fails; the failed [`SetupStep`]
/// and its errno are first reported on `ends.child` ([`report_setup_failed`]). With no `proc` there
/// is no walk: `false` if `close_range` fails, with no report.
///
/// # Safety
///
/// As [`probe_child`]'s.
unsafe fn keep_only_own(proc: Option<&crate::identity::ProcDir>, ends: Ends) -> bool {
    use std::os::fd::IntoRawFd;

    // SAFETY: async-signal-safe calls in the forked child, on descriptors it holds.
    unsafe {
        libc::close(ends.parent);
        let close_range = |first: libc::c_uint, last: libc::c_uint| {
            libc::syscall(libc::SYS_close_range, first, last, 0 as libc::c_uint) == 0
        };
        let Some(proc) = proc else {
            let ranges = ranges_around(ends.child as libc::c_uint, None);
            return ranges.iter().flatten().all(|&(first, last)| close_range(first, last));
        };
        #[cfg(test)]
        let opened = match super::fault::probe_setup_fails(SetupStep::OpenFdDir) {
            Some(errno) => Err(rustix::io::Errno::from_raw_os_error(errno)),
            None => proc.open_own_fd_dir(),
        };
        #[cfg(not(test))]
        let opened = proc.open_own_fd_dir();
        let dir = match opened {
            Ok(dir) => dir.into_raw_fd(),
            // The parent classifies the errno; this child only says it.
            Err(errno) => {
                report_setup_failed(ends.child, SetupStep::OpenFdDir, errno.raw_os_error());
                return false;
            }
        };
        let ranges = ranges_around(ends.child as libc::c_uint, Some(dir as libc::c_uint));
        if ranges.iter().flatten().all(|&(first, last)| close_range(first, last)) {
            libc::close(dir);
            return true;
        }
        match close_listed(dir, &[ends.child], Closing::Every).map_err(|failed| failed.errno) {
            Ok(()) => true,
            Err(errno) => {
                report_setup_failed(ends.child, SetupStep::Walk, errno);
                false
            }
        }
    }
}

/// Writes the report that `step` failed with `errno` ([`SETUP_FAILED_LEN`]) to the child's end
/// `fd`: one raw `write`, with no allocation or formatting. A write that fails is lost: the parent
/// then sees the child exit [`ABANDONED`] without a report, as it does for the failures that report
/// no errno.
///
/// # Safety
///
/// As [`probe_child`]'s.
unsafe fn report_setup_failed(fd: libc::c_int, step: SetupStep, errno: i32) {
    let mut report = [0u8; SETUP_FAILED_LEN];
    report[0] = step.tag();
    report[1..].copy_from_slice(&errno.to_ne_bytes());
    // SAFETY: an async-signal-safe `write` of a local buffer, in the forked child.
    unsafe {
        libc::write(fd, report.as_ptr().cast(), report.len());
    }
}

/// The non-empty ranges of descriptors, in order, that cover every number but `kept` and `dir`, if
/// there is a `dir`: below the lower, between, above the higher. `close_range` refuses an empty range.
fn ranges_around(kept: libc::c_uint, dir: Option<libc::c_uint>) -> [Option<(libc::c_uint, libc::c_uint)>; 3] {
    debug_assert_ne!(Some(kept), dir, "the walk's directory is not the kept descriptor");
    let other = dir.unwrap_or(kept);
    let (low, high) = (kept.min(other), kept.max(other));
    [
        low.checked_sub(1).map(|last| (0, last)),
        (high - low > 1).then(|| (low + 1, high - 1)),
        high.checked_add(1).map(|first| (first, libc::c_uint::MAX)),
    ]
}

/// The signals a probe's child raises on itself: the kernel sends each synchronously, for the child's
/// own instruction or syscall (a fault, a seccomp kill action, its own `abort`), so the same child
/// meets it again. Every other signal can only come from outside (`kill(2)`, the OOM killer, an OOM
/// daemon, a supervisor, a terminal): it ends one probe and says nothing of the host.
const SELF_RAISED_SIGNALS: [i32; 7] = [
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGTRAP,
    libc::SIGSYS,
    libc::SIGABRT,
];

/// How a probe's child ended, as its reap saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeEnd {
    Signal(i32),
    Exit(i32),
    /// Reaped by another reaper, or by the kernel with `SIGCHLD` ignored (`ECHILD`).
    Elsewhere,
}

/// Kills the probe's `child` (`pid`), releases it ([`release_probe`]) and reaps it; no probe process
/// is left unless the reap itself fails. A kill that finds the child already dead or reaped is
/// logged, and is not a failure, nor is a reap that finds it collected elsewhere; any other failure
/// of the kill is a `warn`, and the release ends the child. The reap waits for ever: the child is
/// ours, killed or released, so it exits.
fn kill_and_reap(
    pid: libc::pid_t,
    child: &OwnedChild,
    channel: std::os::unix::net::UnixStream,
) -> io::Result<ProbeEnd> {
    match child.signal(Sig::Kill) {
        Ok(Sent::Delivered | Sent::Exited) => {}
        Ok(Sent::Gone) => log::debug!(
            "containment::cgroup: the placement probe's child {pid} had already exited, or was reaped by another reaper in this process, when it was to be killed"
        ),
        Err(e) => log::warn!(
            "containment::cgroup: the kill of the placement probe's child {pid} failed ({report}); it is released to exit by itself",
            report = crate::error::Report(&e)
        ),
    }
    release_probe(pid, channel);
    reap_through(pid, child)
}

/// Sends the probe's child `pid` its release byte and closes `channel`. Unlike the close, the byte
/// ends the child even if a process forked meanwhile holds a copy of `channel`. `MSG_NOSIGNAL`: a
/// child already gone answers `EPIPE`, not `SIGPIPE`.
fn release_probe(pid: libc::pid_t, channel: std::os::unix::net::UnixStream) {
    let sent = loop {
        match rustix::net::send(&channel, &[0], rustix::net::SendFlags::NOSIGNAL) {
            Err(rustix::io::Errno::INTR) => continue,
            other => break other,
        }
    };
    match sent {
        Ok(_) | Err(rustix::io::Errno::PIPE | rustix::io::Errno::CONNRESET) => {}
        Err(e) => log::warn!(
            "containment::cgroup: the placement probe's child {pid} could not be released ({report}); it exits once every copy of its socket closes",
            report = crate::error::Report(&e)
        ),
    }
}

/// Reaps the probe's child `pid`, waiting for it to exit.
fn reap_through(pid: libc::pid_t, child: &OwnedChild) -> io::Result<ProbeEnd> {
    use std::os::unix::process::ExitStatusExt as _;

    let end = match child.wait(None).map_err(Error::into_io)? {
        ChildWaitOutcome::Exited(ExitRecord::Status(status)) => match status.signal() {
            Some(signo) => ProbeEnd::Signal(signo),
            None => ProbeEnd::Exit(status.code().unwrap_or(-1)),
        },
        ChildWaitOutcome::Exited(ExitRecord::Unreadable { si_code }) => {
            debug_assert!(
                false,
                "a look at the probe's pidfd returned si_code {si_code}, which is no exit record: \
                 a kernel contract, which no policy's errno breaks"
            );
            ProbeEnd::Exit(-1)
        }
        ChildWaitOutcome::Foreign(_) => {
            reaped_elsewhere(pid);
            ProbeEnd::Elsewhere
        }
        ChildWaitOutcome::DeadlinePassed => unreachable!("a wait with no deadline does not pass one"),
    };
    #[cfg(test)]
    super::fault::record_probe_end(end);
    Ok(end)
}

/// Notes that the probe's child `pid` was reaped elsewhere (`ECHILD` cannot tell another reaper from
/// an ignored `SIGCHLD`): nothing of the probe is left.
fn reaped_elsewhere(pid: libc::pid_t) {
    log::debug!(
        "containment::cgroup: the placement probe's child {pid} was reaped by another reaper in this process or, with SIGCHLD ignored, by the kernel as it exited"
    );
}

/// What the probe's child's `end` says of it, in words, as `read` set the scene: a child that
/// reported a failed [`SetupStep`] states the step it reported failing (the errno is the error's
/// source) and that it was ended, then how; a child that was `Gone` says why first; every end is a full
/// clause. The end is as the reap returned it.
fn describe_end(read: &ProbeRead, end: ProbeEnd) -> String {
    let ended = match end {
        ProbeEnd::Signal(signo) => format!("it was killed by signal {signo}"),
        ProbeEnd::Exit(ABANDONED) if matches!(read, ProbeRead::SetupFailed(..)) => {
            format!("it exited ABANDONED ({ABANDONED})")
        }
        ProbeEnd::Exit(ABANDONED) => format!(
            "it exited ABANDONED ({ABANDONED}): it could not set up its descriptors or send its report, its socket closed with no release byte, or its parent was gone"
        ),
        ProbeEnd::Exit(status) => format!("it exited with status {status}"),
        ProbeEnd::Elsewhere => {
            "it was reaped by another reaper or, with SIGCHLD ignored, by the kernel as it exited, so its status is lost"
                .to_owned()
        }
    };
    match read {
        ProbeRead::SetupFailed(step, _) => {
            let failed = match step {
                SetupStep::OpenFdDir => "open its /proc/self/fd",
                SetupStep::Walk => "close its other descriptors by a walk of its /proc/self/fd",
            };
            format!("the probe's child could not {failed} (it reported the failure); it was ended: {ended}")
        }
        ProbeRead::Gone(why) => format!("{why}: {ended}"),
        ProbeRead::Answer(_) => ended,
    }
}

/// Logs how the probe's child `pid` ended: `debug` for the ends the probe makes (the kill, the
/// release) and for any end of a child that reported a failed [`SetupStep`], whose cause is the
/// returned error; `warn` for any other, which is the child's own doing.
fn log_probe_end(pid: libc::pid_t, read: &ProbeRead, end: ProbeEnd) {
    match (read, end) {
        (ProbeRead::SetupFailed(..), _) | (_, ProbeEnd::Signal(libc::SIGKILL) | ProbeEnd::Exit(RELEASED)) => {
            log::debug!(
                "containment::cgroup: the placement probe's child {pid} ended: {}",
                describe_end(read, end)
            );
        }
        // `reaped_elsewhere` logged it.
        (_, ProbeEnd::Elsewhere) => {}
        (_, other) => log::warn!(
            "containment::cgroup: the placement probe's child {pid} ended on its own: {}",
            describe_end(read, other)
        ),
    }
}

/// What the probe learned from its child, before the child's end is known.
enum ProbeRead {
    /// The child reported and its cgroup read stands: the verdict, or why there is none.
    Answer(Result<(), Unreadable>),
    /// The child ended before it reported, or before the read was confirmed to have named it: these
    /// words, then its status once it is reaped, say why.
    Gone(&'static str),
    /// The child's descriptor setup failed at this step, and it reported the errno
    /// ([`report_setup_failed`]); its status once it is reaped is part of the answer.
    SetupFailed(SetupStep, i32),
}

/// The probe's `read` of its child's cgroup, once the child's pidfd has said (`peeked`) whether the
/// child had exited: the read stands only if it had not. A peek the kernel answers only with `ECHILD`
/// (a foreign reap, `Foreign`) or `EBADF`/`EINVAL` (a pidfd that is not ours); a policy may answer
/// another errno, which is the probe's own failure.
fn confirmed(read: Result<(), Unreadable>, peeked: Result<PeekOutcome, Error>) -> ProbeRead {
    match peeked {
        Ok(PeekOutcome::Running) => ProbeRead::Answer(read),
        Ok(PeekOutcome::Exit(_) | PeekOutcome::Foreign(_)) => ProbeRead::Gone(
            "the probe's child had exited by the time its cgroup read was confirmed, so the read may describe another process",
        ),
        Err(e) => ProbeRead::Answer(Err(Unreadable::Probe(e.into_io()))),
    }
}

/// Ends `probe` without reading its child's report, which the kernel's answer made moot.
fn end_unread(probe: Probe) -> io::Result<()> {
    let pid = probe.pid;
    let end = probe.end()?;
    log::debug!("containment::cgroup: the placement probe's child {pid} was ended unread: {end:?}");
    Ok(())
}

/// The `/proc` of a [`Same`](crate::identity::ProcView::Same) `view`; any other view is why no
/// process's cgroup can be read by its pid.
fn own_view(view: crate::identity::ProcView) -> Result<crate::identity::ProcDir, Unreadable> {
    match view {
        crate::identity::ProcView::Same(dir) => Ok(dir),
        crate::identity::ProcView::Diverged => Err(Unreadable::Diverged),
        crate::identity::ProcView::Unassessable(why) => Err(match why.refusal() {
            Some(refusal) => Unreadable::Refused(refusal),
            None => Unreadable::View(why),
        }),
    }
}

/// Forks the probe, a non-dumpable child of this process, and places it (see [`front_placement`]). The
/// kernel is first asked on the probe's pidfd whether it has `PIDFD_GET_INFO`: present, the probe is
/// ended before any `/proc` read. Absent or refused, the same placement reads the probe's cgroup
/// through `/proc` ([`place_through_proc`]). Each is asked once. A `/proc` that does not open answers only
/// there: the probe asked on does without it.
fn probe_placement(kernel: &crate::identity::SpawnKernel) -> Result<(), Unplaced> {
    let opened = kernel.open_proc();
    #[cfg(test)]
    let dumpable = super::fault::probe_kept_dumpable();
    #[cfg(not(test))]
    let dumpable = false;
    let Some((probe, asked)) = ask_on_probe(kernel, opened.as_ref().ok(), dumpable)? else {
        return Ok(());
    };
    let view = match opened {
        Ok(dir) => crate::identity::proc_view_in(&**kernel, dir),
        Err(why) => crate::identity::ProcView::Unassessable(why.into()),
    };
    place_through_proc(kernel, probe, view).map_err(|why| Unplaced::Proc(asked, why))
}

/// Forks a probe ([`fork_probe`], over `proc` and `dumpable`) and asks the kernel on its pidfd
/// whether it has `PIDFD_GET_INFO`. `None` once it answered present, the probe ended unread; else the
/// probe, still running, and the answer.
fn ask_on_probe(
    kernel: &crate::identity::SpawnKernel,
    proc: Option<&crate::identity::ProcDir>,
    dumpable: bool,
) -> Result<Option<(Probe, InfoAnswer)>, Unplaced> {
    let probe = fork_probe(
        proc,
        rustix::process::getpid().as_raw_nonzero().get(),
        dumpable,
        std::sync::Arc::clone(kernel),
    )
    .map_err(|e| Unplaced::Unasked(OwnStep::ForkProbe, e))?;
    let pidfd = probe
        .child
        .pidfd()
        .expect("a probe's child holds the pidfd its fork made");
    match ask(kernel, pidfd) {
        Some(asked) => Ok(Some((probe, asked))),
        None => end_unread(probe)
            .map(|()| None)
            .map_err(|e| Unplaced::Unasked(OwnStep::EndProbe, e)),
    }
}

/// What `kernel` answers on `pidfd` when asked whether it has `PIDFD_GET_INFO`: `None` for present,
/// which places the task.
fn ask(kernel: &crate::identity::SpawnKernel, pidfd: BorrowedFd<'_>) -> Option<InfoAnswer> {
    match kernel.pidfd_info(pidfd) {
        crate::identity::Support::Present(_) => None,
        crate::identity::Support::Absent => Some(InfoAnswer::Absent),
        crate::identity::Support::Refused(errno) => Some(InfoAnswer::Refused(errno)),
    }
}

/// Places this process (see [`front_placement`]): the kernel is asked whether it has
/// `PIDFD_GET_INFO` on a pidfd of this process, and present places. Where that `pidfd_open` is refused,
/// it is asked on a forked probe's pidfd instead, which the fork makes with no `pidfd_open`
/// (`PIDFD_SELF` answers no ioctl). Absent or refused, this process's cgroup is read through `/proc` by
/// its number, as a child's would be.
fn own_placement(kernel: &crate::identity::SpawnKernel) -> Result<(), Unplaced> {
    let pid = rustix::process::getpid();
    let asked = match kernel.pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(pidfd) => {
            // Off a closed std slot: the ask logs, and a logger's write to stderr would land on it.
            let pidfd = crate::above_stdio::above_stdio(pidfd).map_err(|e| Unplaced::Unasked(OwnStep::MovePidfd, e))?;
            match ask(kernel, pidfd.as_fd()) {
                None => return Ok(()),
                Some(asked) => asked,
            }
        }
        Err(errno) if crate::identity::FailedCall::pidfd_open(errno).refusal().is_some() => {
            // The probe's own cgroup is not read, so it needs no `/proc` to close its descriptors by.
            match ask_on_probe(kernel, None, false)? {
                None => return Ok(()),
                Some((probe, asked)) => {
                    end_unread(probe).map_err(|e| Unplaced::Unasked(OwnStep::EndProbe, e))?;
                    asked
                }
            }
        }
        Err(errno) => return Err(Unplaced::Unasked(OwnStep::OpenPidfd, errno.into())),
    };
    let own = u32::try_from(pid.as_raw_nonzero().get()).expect("a pid is positive");
    own_view(crate::identity::proc_view_with(&**kernel))
        .and_then(|proc_dir| read_cgroup(kernel, &proc_dir, own))
        .map_err(|why| Unplaced::Proc(asked, why))
}

/// The cgroup read of `pid` through `proc_dir`, as [`probe_placement`] and [`own_placement`] judge it:
/// a read that is not shown the entry of a task that has not exited is `/proc` hiding it.
fn read_cgroup(
    kernel: &crate::identity::SpawnKernel,
    proc_dir: &crate::identity::ProcDir,
    pid: u32,
) -> Result<(), Unreadable> {
    use crate::identity::pid_file::ReadOutcome;

    match crate::identity::pid_file::read(&**kernel, proc_dir, pid, "cgroup") {
        Ok(ReadOutcome::Read(bytes)) => crate::identity::utf8(bytes).map(drop).map_err(Unreadable::Probe),
        Ok(ReadOutcome::Hidden(e)) => Err(Unreadable::Hidden(e)),
        Ok(ReadOutcome::Exited(e)) => Err(Unreadable::Probe(e)),
        Ok(ReadOutcome::Refused(refusal)) => Err(Unreadable::Refused(refusal)),
        Err(unreadable) => Err(Unreadable::Read(unreadable)),
    }
}

/// [`probe_placement`]'s second half: the probe's cgroup read through `/proc`, `view` being this
/// process's `/proc` as opened for the probe's fork.
fn place_through_proc(
    kernel: &crate::identity::SpawnKernel,
    probe: Probe,
    view: crate::identity::ProcView,
) -> Result<(), Unreadable> {
    let pid = probe.pid;
    let proc_dir = own_view(view)?;
    let mut ready = [0u8; SETUP_FAILED_LEN];
    let readied = loop {
        match std::io::Read::read(&mut probe.channel(), &mut ready) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => break other,
        }
    };
    let read = match (readied, SetupStep::tagged(ready[0])) {
        (Ok(SETUP_FAILED_LEN), Some(step)) => {
            ProbeRead::SetupFailed(step, i32::from_ne_bytes([ready[1], ready[2], ready[3], ready[4]]))
        }
        (Ok(2), _) if ready[0] != 0 => ProbeRead::Answer(Err(Unreadable::Probe(io::Error::other(
            "the probe's child could not make itself non-dumpable",
        )))),
        (Ok(2), _) if i32::from(ready[1]) != libc::SIGKILL => ProbeRead::Answer(Err(Unreadable::Probe(
            io::Error::other("the probe's child could not ask to die with its parent"),
        ))),
        // The child is ours and unreaped, so a read that is not shown its entry is `/proc` hiding it
        // (`ENOENT` under `hidepid=2`, `EPERM` under `hidepid=1`, measured on Linux 7.0); an exit is
        // the probe's own failure. The read is by the child's number, so it counts only if its pidfd
        // shows the child had not exited (else the number may be reused).
        (Ok(2), _) => {
            let child = u32::try_from(pid).expect("a forked child's pid is positive");
            confirmed(read_cgroup(kernel, &proc_dir, child), probe.child.peek())
        }
        (Ok(_), _) => ProbeRead::Gone("the probe's child died before it was ready"),
        (Err(e), _) => ProbeRead::Answer(Err(Unreadable::Probe(e))),
    };
    let end = probe.end().map_err(Unreadable::Probe)?;
    log_probe_end(pid, &read, end);
    concluded(read, end)
}

/// What the probe's `read` of its child, which then `end`ed as given, comes to.
fn concluded(read: ProbeRead, end: ProbeEnd) -> Result<(), Unreadable> {
    match read {
        ProbeRead::Answer(answer) => answer,
        ProbeRead::Gone(_) => Err(Unreadable::Gone(end, io::Error::other(describe_end(&read, end)))),
        ProbeRead::SetupFailed(SetupStep::Walk, errno) => Err(Unreadable::Setup(crate::error::io_context(
            describe_end(&read, end),
            io::Error::from_raw_os_error(errno),
        ))),
        ProbeRead::SetupFailed(SetupStep::OpenFdDir, errno) => {
            use crate::identity::OwnUnreadable;

            // The child's `openat2` of its own `/proc/self/fd`.
            Err(
                match OwnUnreadable::opening(rustix::io::Errno::from_raw_os_error(errno)) {
                    OwnUnreadable::Refused(refusal) => Unreadable::Refused(refusal),
                    OwnUnreadable::Failed(e) => {
                        Unreadable::Setup(crate::error::io_context(describe_end(&read, end), e))
                    }
                },
            )
        }
    }
}

#[cfg(test)]
#[path = "reach_tests.rs"]
mod reach_tests;

#[cfg(test)]
#[path = "check_failure_tests.rs"]
mod check_failure_tests;
