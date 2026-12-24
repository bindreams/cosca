//! Stable-across-time process identity.
//!
//! A bare PID is unsafe: the OS recycles PIDs, so the same number can name a
//! different process minutes later. [`ProcessId`] pairs the PID with a raw
//! kernel *key* — a per-process value fixed at creation — so equality
//! distinguishes "the same process" from "a reused PID".
//!
//! The key is the RAW kernel value (Windows creation `FILETIME`, macOS the unique id `p_uniqueid`,
//! Linux the inode of the process's pidfd on pidfs, 6.9+, else the `/proc` `starttime` jiffies),
//! compared exactly. A Linux id holds one of the two kinds, and ids of
//! different kinds never compare equal. It is deliberately NOT a wall-clock time: deriving
//! wall-clock from boot time drifts under NTP and would silently break
//! `Eq`/`Hash`. The human-facing wall-clock lives in `created_at()`,
//! allowed to drift and never used for identity. Only on Windows is anything ordered (the tree
//! walk's PID-reuse guard): not by the key but by an `OrderKey`, the process sequence number.
//!
//! An id means the same process only within one boot, so it is stored beside the [`Session`] it was read in, and
//! comes back as an [`UncheckedProcessId`].

pub(crate) mod probe;
pub(crate) mod stat_parse;

#[path = "identity/state.rs"]
mod state;
pub use state::{Existence, Liveness, Resolved};

#[path = "identity/session.rs"]
mod session;
pub use session::Session;

#[path = "identity/unchecked.rs"]
mod unchecked;
pub use unchecked::UncheckedProcessId;

#[cfg(feature = "serde")]
#[path = "identity/decimal.rs"]
mod decimal;

#[path = "identity/tree.rs"]
mod tree;
pub use tree::Recursive;

// Before `backend`: its `Kernel` impls use the macro.
#[macro_use]
#[path = "identity/forward_kernel.rs"]
mod forward_kernel;

#[cfg_attr(windows, path = "identity/windows.rs")]
#[cfg_attr(target_os = "linux", path = "identity/linux.rs")]
#[cfg_attr(target_os = "macos", path = "identity/macos.rs")]
mod backend;

#[cfg(all(test, any(windows, target_os = "macos")))]
#[path = "identity/fake_rows.rs"]
mod fake_rows;

#[cfg(all(windows, test))]
#[path = "identity/windows_fixture.rs"]
pub(crate) mod windows_fixture;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
compile_error!("cosca::identity is implemented only for Windows, Linux, and macOS");

use crate::error::Error;

/// A process identifier as the OS knows it (matches `std::process::id`).
pub type RawPid = u32;

/// What makes a [`ProcessId`] one process and not a later holder of its pid: a raw, per-process
/// kernel value, opaque, compared exactly. Interpreted into a wall-clock time only by
/// `created_at`. Linux has two kinds, [`backend::Key`]; Windows and macOS one.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Key(#[cfg_attr(feature = "serde", serde(with = "decimal"))] u64);

#[cfg(not(target_os = "linux"))]
impl Key {
    pub(crate) fn from_raw(v: u64) -> Key {
        Key(v)
    }

    pub(crate) fn raw(self) -> u64 {
        self.0
    }

    /// Whether the number depends on the time namespace it was read in: only Linux has them.
    fn depends_on_time_ns(self) -> bool {
        false
    }

    /// This backend's default kind, for tests that run on every platform.
    #[cfg(test)]
    pub(crate) fn for_test(v: u64) -> Key {
        Key(v)
    }

    /// The same kind with another value.
    #[cfg(test)]
    fn other_value(self) -> Key {
        Key(self.0.wrapping_add(1))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use backend::Key;

/// Where a process falls in the order of process creation: comparable only with keys read on this
/// host this boot. The tree walk's PID-reuse guard orders by it where [`ORDER_AFTER_PARENT`], and
/// only Windows reads one: the `ProcessSequenceNumber`, a creation counter, so no two processes share
/// a key and a process always follows its creator. Not the identity.
///
/// Built only inside `identity`, by the Windows read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OrderKey(u64);

impl OrderKey {
    #[cfg(test)]
    pub(crate) fn for_test(v: u64) -> OrderKey {
        OrderKey(v)
    }
}

/// Whether a process's order after its parent is what proves the parent, where elsewhere its own
/// `ppid`, read after the parent, is. True only on Windows, where the parent field is the creator
/// and never updated: a `ppid` can name a pid a later process holds now, and a second read of the
/// process shows nothing new. A process must then order strictly after its parent ([`keeps_order`]),
/// the backend reads an [`OrderKey`] only there, and [`ProcessId::parent`] does not read its process
/// again. False elsewhere: reparenting updates `ppid`, so the read under the
/// parent is the proof, and an order rule would drop a child whose in-tree tracer started after it
/// (XNU's `PT_ATTACH` makes the tracer the parent).
#[cfg(windows)]
pub(crate) const ORDER_AFTER_PARENT: bool = true;
#[cfg(not(windows))]
pub(crate) const ORDER_AFTER_PARENT: bool = false;

/// The PID-reuse keep-predicate where [`ORDER_AFTER_PARENT`] (the crate's core safety invariant, see
/// the tree walk's module docs): a process descends from `bound`'s owner only if its order key is
/// strictly after it. Keys are unique there, so the strict rule loses no genuine child. Callers go
/// through [`keeps`].
fn keeps_order(key: OrderKey, bound: OrderKey) -> bool {
    key > bound
}

/// The one keep rule, for [`ProcessId::of_ordered_with`]'s order bound and [`ProcessId::parent`]:
/// [`keeps_order`] over the optional keys of a read and of its bound: with no `bound` nothing
/// applies and the read is kept; under one, a read with no order key is not.
pub(crate) fn keeps(order: Option<OrderKey>, bound: Option<OrderKey>) -> bool {
    bound.is_none_or(|bound| order.is_some_and(|order| keeps_order(order, bound)))
}

/// The candidate's own parent number, as one ordered read found it: in the record or on the handle
/// that gave the candidate's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentRead {
    /// The read was not asked for the parent number.
    NotAsked,
    /// The parent number the read found.
    Is(RawPid),
    /// The read asked and could not find it.
    Unreadable,
}

impl ParentRead {
    /// What a read that found no process says of the parent number: it could not read it if it
    /// `asked`, else it was not asked.
    fn not_read(asked: bool) -> ParentRead {
        if asked {
            ParentRead::Unreadable
        } else {
            ParentRead::NotAsked
        }
    }
}

/// What a backend's one read of a process says: its key and its order key, which is `Some` exactly
/// where [`ORDER_AFTER_PARENT`], and the parent number found by the same read.
struct OrderedRead {
    read: Resolved<(Key, Option<OrderKey>)>,
    parent: ParentRead,
    cause: UnknownCause,
}

/// What an ordered read of a pid says: the identity and the order key it bounds its children by
/// (`Some` only where [`ORDER_AFTER_PARENT`]), or why there is none.
type Ordered = (Resolved<(ProcessId, Option<OrderKey>)>, UnknownCause);

/// What a read of a candidate under its parent says: `Ok(None)` for one that is gone (or no longer
/// its parent's child, or not ordered after the bound), `Err` for one that could not be read.
pub(crate) type Resolution = Result<Option<(ProcessId, Option<OrderKey>)>, Error>;

/// What `read`, the answer of an ordered read of `pid`, says: `Unknown` is the error of
/// [`unqueryable_read`], `label` (`pid` or `ppid`) naming the subject. The one mapping of the
/// shared read, for the tree walk and for [`ProcessId::parent`].
pub(crate) fn resolution_of<T>(
    label: &str,
    pid: RawPid,
    read: (Resolved<T>, UnknownCause),
) -> Result<Option<T>, Error> {
    match read {
        (Resolved::Found(read), _) => Ok(Some(read)),
        (Resolved::Gone, _) => Ok(None),
        (Resolved::Unknown, cause) => Err(unqueryable_read(label, pid, cause)),
    }
}

/// The error for a `subject` (`pid N` / `ppid N`) that exists but read `Unknown`: the `/proc`
/// view when that is why, else access.
pub(crate) fn unqueryable(subject: &str, cause: UnknownCause) -> Error {
    cause.into_error(subject).unwrap_or_else(|| Error::Unassessable {
        detail: format!("{subject} exists but could not be queried (access denied?)"),
        source: None,
    })
}

/// [`unqueryable`] for the ordered read of `pid` that left `Unknown` with `cause`: the subject is
/// `label pid`, or the parent whose proof failed when `cause` blames it, in which case a note says
/// which read was left unanswered: `pid`'s. This is the one place that words it.
pub(crate) fn unqueryable_read(label: &str, pid: RawPid, mut cause: UnknownCause) -> Error {
    match cause.blamed_parent() {
        Some(parent) => {
            // The candidate's own failed read, when it had one, is a peer of the parent's proof.
            let own = cause
                .take_candidate()
                .and_then(|own| own.into_error(&format!("{label} {pid}")));
            unqueryable(&format!("ppid {parent}"), cause)
                .with_note(&format!("reading pid {pid}"))
                .with_peers(own.map(std::sync::Arc::new))
        }
        None => unqueryable(&format!("{label} {pid}"), cause),
    }
}

/// What [`OrderedRead::judged`] makes of a read before the parent is proved again.
enum Judged {
    /// The answer, whatever the proof of the parent says.
    Settled(Ordered),
    /// The read did not prove another parent: this is the answer if the parent is still held. A
    /// parent that is gone makes it `Gone`, and one that cannot be proved `Unknown` blaming the
    /// parent.
    IfParentHolds(Ordered),
}

impl Judged {
    /// The answer, given `proof` that the named parent still holds its pid: `Ok(())` if it does,
    /// else the answer the failed proof gives. A [`Judged::Settled`] answer never asks for it.
    fn proved(self, proof: impl FnOnce() -> Result<(), Ordered>) -> Ordered {
        match self {
            Judged::Settled(answer) => answer,
            Judged::IfParentHolds(answer) => match proof() {
                Ok(()) => answer,
                // A proof that cannot be made decides the answer, and keeps the candidate's own
                // failed read beside its cause.
                Err((Resolved::Unknown, cause)) => match answer {
                    (Resolved::Unknown, own) => (Resolved::Unknown, cause.beside_candidate(own)),
                    (_, _) => (Resolved::Unknown, cause),
                },
                Err(verdict) => verdict,
            },
        }
    }
}

impl OrderedRead {
    /// A read that found no process: `read` is `Gone` or `Unknown` (it has no found value). There is
    /// no record to take a parent number from, so a read that `asked_parent` is told it could not
    /// read it ([`ParentRead::Unreadable`]), and one that did not ask says so.
    #[cfg(not(windows))]
    fn missing(read: Resolved<std::convert::Infallible>, cause: UnknownCause, asked_parent: bool) -> OrderedRead {
        OrderedRead {
            read: read.map(|never| match never {}),
            parent: ParentRead::not_read(asked_parent),
            cause,
        }
    }

    /// The read, as the answer about the process `expected` names (`None`: any): a key that is
    /// another's is `Gone`, with the parent number it found left for [`judged`](Self::judged).
    #[cfg(target_os = "macos")]
    fn against(self, expected: Option<Key>) -> OrderedRead {
        match (&self.read, expected) {
            (Resolved::Found((key, _)), Some(expected)) if *key != expected => OrderedRead {
                read: Resolved::Gone,
                parent: self.parent,
                cause: UnknownCause::default(),
            },
            _ => self,
        }
    }

    /// The read with no parent named: the id and order key of `pid`.
    fn unclaimed(self, pid: RawPid) -> Ordered {
        (
            self.read.map(|(key, order)| (ProcessId { pid, key }, order)),
            self.cause,
        )
    }

    /// The read for `pid`, whose caller was told `parent` created it. A key not after `bound` (given
    /// only where [`ORDER_AFTER_PARENT`]), a found read with no order key under a bound, another
    /// parent's number, or a `Gone` read settles the answer; every other read waits on the proof of
    /// `parent` ([`Judged`]). The bound is checked first, so a candidate that cannot be the
    /// parent's child never asks for a proof that might fail.
    fn judged(self, pid: RawPid, parent: RawPid, bound: Option<OrderKey>) -> Judged {
        let OrderedRead {
            read,
            parent: claimed,
            cause,
        } = self;
        debug_assert!(
            claimed != ParentRead::NotAsked,
            "a parent was named, so its number must be asked for"
        );
        debug_assert!(
            bound.is_none() || ORDER_AFTER_PARENT,
            "a bound is handed out only where ORDER_AFTER_PARENT"
        );
        match (claimed, read) {
            (_, Resolved::Found((_, order))) if !keeps(order, bound) => {
                Judged::Settled((Resolved::Gone, UnknownCause::default()))
            }
            (ParentRead::Is(found), _) if found != parent => Judged::Settled((Resolved::Gone, UnknownCause::default())),
            (_, Resolved::Gone) => Judged::Settled((Resolved::Gone, cause)),
            (ParentRead::Is(_), Resolved::Found((key, order))) => {
                Judged::IfParentHolds((Resolved::Found((ProcessId { pid, key }, order)), cause))
            }
            // The candidate's own failure, which a held parent lets stand.
            (_, Resolved::Found(_) | Resolved::Unknown) => Judged::IfParentHolds((Resolved::Unknown, cause)),
        }
    }
}

/// The backend's one read of `pid`, asking for its parent number when `ask_parent`. `expected`: see
/// [`ProcessId::of_ordered_with`].
fn read_ordered(kernel: &dyn Kernel, pid: RawPid, expected: Option<Key>, ask_parent: bool) -> OrderedRead {
    let read = backend::ordered_read(kernel, pid, expected, ask_parent);
    debug_assert!(
        match &read.read {
            Resolved::Found((_, order)) => order.is_some() == ORDER_AFTER_PARENT,
            _ => true,
        },
        "a backend reads an order key exactly where ORDER_AFTER_PARENT"
    );
    read
}

/// A process identity that stays unique across time: `(pid, key)`.
/// `Eq`/`Hash` are over the pair, so a recycled PID never compares equal to the
/// original process, except on Linux below 6.9, where the key is the `/proc` start time in clock
/// ticks and a pid taken again within the same tick compares equal (see
/// [`Process::kill_tree`](crate::Process::kill_tree)).
///
/// An id only names a process: to act on one, open a [`Process`](crate::Process) from it; for a
/// process you spawn, use a [`Child`](crate::Child).
///
/// To keep one past this process, store it beside a [`Session`]: with the `serde` feature it is `Serialize`. It is
/// read back as an [`UncheckedProcessId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ProcessId {
    pid: RawPid,
    key: Key,
}

/// What a read of a pid's identity answers: who holds it, and why it could not be read when the read
/// knows ([`UnknownCause`], set only for [`Resolved::Unknown`]).
pub(crate) type NumberRead = (Resolved<ProcessId>, UnknownCause);

impl ProcessId {
    /// The raw OS process id. NOTE: a bare PID is not unique across time — use
    /// the whole `ProcessId` for identity, comparison, and map keys.
    pub fn pid(&self) -> RawPid {
        self.pid
    }

    /// The key, for the arguments of the Windows console-event proxy and for tests that compare it with a
    /// stated one. Nothing orders by it: that is [`OrderKey`]'s.
    #[cfg(any(windows, test))]
    pub(crate) fn key(&self) -> Key {
        self.key
    }

    /// The same pid with another value of this id's own kind of key: what a later holder of the
    /// pid would have.
    #[cfg(test)]
    pub(crate) fn with_other_value(&self) -> ProcessId {
        ProcessId {
            pid: self.pid,
            key: self.key.other_value(),
        }
    }

    /// Resolve the live identity of `pid`. [`Resolved::Gone`] means the OS reports no such
    /// process; [`Resolved::Unknown`] means it refused the question (typically an
    /// unprivileged caller querying a service) — the process may well be running.
    pub fn of(pid: RawPid) -> Resolved<ProcessId> {
        Self::of_explained(pid).0
    }

    /// [`of`](Self::of), and why it was [`Resolved::Unknown`] when the read itself knows.
    pub(crate) fn of_explained(pid: RawPid) -> NumberRead {
        Self::of_with(&HostKernel, pid)
    }

    /// [`of_explained`](Self::of_explained) through `kernel`: the by-pid identity read that keeps no
    /// handle. An open by pid reads through the handle it keeps instead: `of_opened_with` on Linux, and
    /// `of_held_with` from `WindowsProcess::open_pid` on Windows. macOS has no handle to keep, and its
    /// `MacosProcess::open_pid` reads here.
    ///
    /// It answers who has the number. A caller that holds a `ProcessId` and asks whether that process still has
    /// it calls [`exists_with`](Self::exists_with).
    pub(crate) fn of_with(kernel: &dyn Kernel, pid: RawPid) -> NumberRead {
        #[cfg(target_os = "linux")]
        {
            let (read, cause) = backend::of(kernel, pid);
            (read.map(|key| ProcessId { pid, key }), cause)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (read, cause) = backend::start_token(kernel, pid);
            (read.map(|key| ProcessId { pid, key }), cause)
        }
    }

    /// `Err(Gone)` if another process now holds `self`'s pid, `Err(Unknown)` (blaming the parent) if
    /// that cannot be proved.
    fn still_held<T>(&self, kernel: &dyn Kernel) -> Result<(), (Resolved<T>, UnknownCause)> {
        match self.exists_with(kernel) {
            (Existence::Present, _) => Ok(()),
            (Existence::Gone, _) => Err((Resolved::Gone, UnknownCause::default())),
            (Existence::Unknown, cause) => Err((Resolved::Unknown, cause.of_parent(self.pid))),
        }
    }

    /// [`of_with`](Self::of_with), with the order key of the same read beside the id: the one entry
    /// that reads a pid under a parent, for the tree walk's candidates and for
    /// [`parent`](Self::parent)'s second read of its own process.
    ///
    /// `expected`: the key of the process the caller means, when it has one. A pid whose key is read
    /// and is another's is [`Resolved::Gone`], whatever else its read says, and so, on Linux, is one that
    /// changed holder during the read. One whose key cannot be read is [`Resolved::Unknown`], as its
    /// holder may be the process meant.
    ///
    /// `parent`: the process the caller was told is this one's parent. Each backend's read carries
    /// the process's parent number from the record or handle that gives the id, and a process with
    /// another parent number now is [`Resolved::Gone`] whatever else the read said: the pid has
    /// changed hands, or the process was reparented. A number that is read does not yet name the
    /// parent, which may have been reaped and its number taken, so `parent` is then proved again: a
    /// number that no longer holds it is [`Resolved::Gone`] too, and one whose proof cannot be made
    /// is [`Resolved::Unknown`], blaming the parent. The candidate's own failure is blamed on it only
    /// while the parent is held ([`Judged`]).
    ///
    /// `order_bound`, only with a `parent` and only where [`ORDER_AFTER_PARENT`]: the order key the
    /// read must follow ([`keeps_order`]). A read that does not is [`Resolved::Gone`], settled
    /// before the parent is proved, so a proof that would fail never turns a process that cannot be
    /// the child into an error. The order key in the answer is the one the caller bounds the
    /// process's own children by: `None` elsewhere.
    pub(crate) fn of_ordered_with(
        kernel: &dyn Kernel,
        pid: RawPid,
        parent: Option<ProcessId>,
        expected: Option<Key>,
        order_bound: Option<OrderKey>,
    ) -> Ordered {
        debug_assert!(
            parent.is_some() || order_bound.is_none(),
            "an order bound is for a read under a named parent"
        );
        let read = read_ordered(kernel, pid, expected, parent.is_some());
        let Some(parent) = parent else {
            return read.unclaimed(pid);
        };
        read.judged(pid, parent.pid(), order_bound)
            .proved(|| parent.still_held(kernel))
    }

    /// The parent number and the order key (`Some` only where [`ORDER_AFTER_PARENT`]) of `self`'s own read, for
    /// [`parent`](Self::parent)'s first read, which names no parent yet and needs the number, which
    /// [`Ordered`] does not carry. The number is only a number: the parent it names may be another
    /// process by now, and where [`ORDER_AFTER_PARENT`] the caller reads that process and orders it
    /// against the key. `expected` is `self`'s key, as for [`of_ordered_with`](Self::of_ordered_with);
    /// [`Resolved::Unknown`] also when the read, or the number in it, cannot be had.
    pub(crate) fn parent_number_and_order_with(
        &self,
        kernel: &dyn Kernel,
    ) -> (Resolved<(RawPid, Option<OrderKey>)>, UnknownCause) {
        let OrderedRead { read, parent, cause } = read_ordered(kernel, self.pid, Some(self.key), true);
        debug_assert!(parent != ParentRead::NotAsked, "the parent number was asked for");
        match (read, parent) {
            (Resolved::Gone, _) => (Resolved::Gone, cause),
            (Resolved::Found((_, order)), ParentRead::Is(number)) => (Resolved::Found((number, order)), cause),
            // The read failed, or it found no parent number in the record or on the handle.
            _ => (Resolved::Unknown, cause),
        }
    }

    /// Where this process falls in the order of process creation (see [`OrderKey`]), for the
    /// anchor's bound on Windows ([`ORDER_AFTER_PARENT`]). [`Resolved::Gone`] and
    /// [`Resolved::Unknown`] mean no key could be read, and a pid that another process holds now is
    /// `Gone`; the [`UnknownCause`] says why when the read itself knows, as for
    /// [`of_with`](Self::of_with).
    #[cfg(windows)]
    pub(crate) fn order_key(&self, kernel: &dyn Kernel) -> (Resolved<OrderKey>, UnknownCause) {
        backend::order_key(kernel, self.pid, self.key)
    }

    /// The proof that this process still holds its pid, for the anchor of a walk: [`Resolved::Found`]
    /// only if it did at the read, with the bound its children must follow (`Some` only where
    /// [`ORDER_AFTER_PARENT`]).
    /// On Windows the order key read is that proof, so the proof and the bound are one read: two
    /// could find a process that exits between them gone, and its children, which Windows does not
    /// reparent, unwalked. Elsewhere [`exists_with`](Self::exists_with) is the proof and there is no
    /// bound. A process gone there is `Gone`, and its children, reparented at its exit, no longer
    /// descend from it.
    pub(crate) fn anchor_bound_with(&self, kernel: &dyn Kernel) -> (Resolved<Option<OrderKey>>, UnknownCause) {
        #[cfg(windows)]
        {
            let (read, cause) = self.order_key(kernel);
            (read.map(Some), cause)
        }
        #[cfg(not(windows))]
        {
            match self.exists_with(kernel) {
                (Existence::Present, _) => (Resolved::Found(None), UnknownCause::default()),
                (Existence::Gone, cause) => (Resolved::Gone, cause),
                (Existence::Unknown, cause) => (Resolved::Unknown, cause),
            }
        }
    }

    /// Build a `ProcessId` from `pid` and the unique id `token` of the process a read found holding
    /// it, without a second read.
    #[cfg(target_os = "macos")]
    pub(crate) fn from_parts(pid: RawPid, token: u64) -> ProcessId {
        ProcessId {
            pid,
            key: Key::from_raw(token),
        }
    }

    /// A test identity with a stated key.
    #[cfg(test)]
    pub(crate) fn from_parts_for_test(pid: RawPid, key: Key) -> ProcessId {
        ProcessId { pid, key }
    }

    /// This process's own identity. Windows reads the current-process pseudo-handle, which
    /// performs no access check at all; macOS reads the caller's own entry by pid, and Linux the
    /// inode of the process's own pidfd (6.9+), or `/proc/self/stat` before it (no `openat2`, no
    /// `/proc` view needed), which no `hidepid` mount or sandbox policy hides from the task itself.
    /// Either way it is resolvable even for a process whose own DACL would deny a foreign by-pid
    /// open.
    ///
    /// # Panics
    /// If the process cannot read its own key: on Linux, if `pidfd_open` of itself fails (a
    /// refusal included) or, before 6.9, if `/proc/self/stat` cannot be read or has no parseable
    /// `starttime` (hard requirements of that backend); on Windows and macOS, if a self-directed
    /// `GetProcessTimes` / `proc_pidinfo` fails, which has no documented cause. Infallible by
    /// design — every caller, including `Process::current()`, relies on it (which returns the
    /// failure as an error on Linux instead).
    pub fn current() -> ProcessId {
        #[cfg(target_os = "linux")]
        {
            Self::try_current().expect(
                "a process must be able to read its own identity (Linux: pidfd_open of itself, and \
                 /proc/self/stat below 6.9, must work)",
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let key = backend::current_token()
                .found()
                .expect("a process must be able to read its own identity");
            ProcessId {
                pid: std::process::id(),
                key,
            }
        }
    }

    /// [`current`](Self::current), with the error it would panic on. On Linux that is a
    /// `pidfd_open` of the process itself that fails, as an open of it would: `Unsupported` when
    /// refused. Elsewhere nothing fails.
    pub(crate) fn try_current() -> Result<ProcessId, crate::error::Error> {
        #[cfg(target_os = "linux")]
        {
            backend::current_key(&HostKernel).map(|key| ProcessId {
                pid: std::process::id(),
                key,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self::current())
        }
    }

    /// Whether a process with this exact identity is still *resolvable* (the
    /// zombie-inclusive sense, matching psutil's `is_running`). [`Existence::Present`] for a
    /// not-yet-reaped zombie on every platform: Linux (`/proc` persists), macOS (`proc_pidinfo`
    /// reads zombies), and Windows (during the post-exit handle window).
    /// [`Existence::Unknown`] when the OS refuses the query — never `Gone`. For "is it still
    /// running?", use [`ProcessId::is_alive`].
    pub fn exists(&self) -> Existence {
        self.exists_with(&HostKernel).0
    }

    /// [`exists`](Self::exists) through `kernel`, and why it was [`Existence::Unknown`] when the
    /// read itself knows; see [`of_with`](Self::of_with).
    pub(crate) fn exists_with(&self, kernel: &dyn Kernel) -> (Existence, UnknownCause) {
        #[cfg(target_os = "linux")]
        {
            backend::exists(kernel, self.pid, self.key)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (read, cause) = backend::start_token(kernel, self.pid);
            (self.existence_from(read), cause)
        }
    }

    /// What `read`, the key now at this pid, says about this process.
    #[cfg(not(target_os = "linux"))]
    fn existence_from(&self, read: Resolved<Key>) -> Existence {
        match read {
            Resolved::Found(t) if t == self.key => Existence::Present,
            Resolved::Found(_) | Resolved::Gone => Existence::Gone,
            Resolved::Unknown => Existence::Unknown,
        }
    }

    /// Whether the process is currently *running* (has not exited). Answers out of the OS's own
    /// exit bookkeeping — on Windows the handle's signaled state, on macOS process state, on Linux
    /// the process's pidfd (6.9+: a live process whose leader thread exited is alive, though
    /// `/proc` shows `Z`) or, before 6.9, its `/proc` state. A reused PID (different key) is never
    /// alive.
    /// [`Liveness::Unknown`] when the OS refuses the query, or answers ambiguously — never
    /// `Dead` on a process we could not assess.
    ///
    /// **An exit *edge* can precede that bookkeeping.** On macOS a pipe or socket EOF on the dying
    /// process's own descriptors fires while the kernel is still tearing the process down, before
    /// it is marked a zombie, which is the state this reads. On Linux a cgroup's drain (`populated
    /// 0`, the edge [`Child::wait_tree`](crate::Child::wait_tree) waits for) comes once a member has
    /// released its memory and files, before its exit is reported to its pidfd. So `Alive` is
    /// briefly reachable for a process that has already exited. cosca's own waits
    /// ([`Process::wait`](crate::Process::wait), `kill_tree`, and `wait_tree` for the root) return
    /// only once the process is a zombie or gone, so this never reads `Alive` after one
    /// ([`Child::kill_tree`](crate::Child::kill_tree) states its exceptions). Confirm a process is finished after any
    /// other exit event by reaping it, or by `waitid(WEXITED | WNOWAIT)` — never by asking this.
    pub fn is_alive(&self) -> Liveness {
        self.is_alive_with(&HostKernel)
    }

    /// [`is_alive`](Self::is_alive) through `kernel`; see [`of_with`](Self::of_with).
    pub(crate) fn is_alive_with(&self, kernel: &dyn Kernel) -> Liveness {
        #[cfg(target_os = "linux")]
        {
            backend::is_running(kernel, self.pid, self.key)
        }
        #[cfg(target_os = "macos")]
        {
            backend::is_running(kernel, self.pid, self.key)
        }
        #[cfg(windows)]
        {
            backend::is_running(kernel, self.pid, self.key)
        }
    }

    /// Whether this process's exit has begun, as the kernel's own exit flag shows: `Found(true)` for a
    /// process exiting, a zombie, or one whose threads all exit; `Found(false)` while a thread runs.
    /// [`Resolved::Gone`] when the pid holds another process, or none, when the read is done (an exit
    /// past its beginning, or a reuse); [`Resolved::Unknown`] when the OS refuses the query.
    ///
    /// The flag shows before the kernel reparents the process's children, so a walk of the tree from
    /// this pid that is followed by a `Found(false)` read met no child the exit moved. Linux: every
    /// thread of the group shows `PF_EXITING` (the leader alone does not tell: `pthread_exit` sets it
    /// while the process runs), read through the checked `/proc`. macOS: `PROC_FLAG_INEXIT` (`P_LEXIT`)
    /// in the flavor-13 record. Where macOS 14's order differs the read does not see the exit, which
    /// is the window a walk always had, never a false answer. Unlike [`is_alive`](Self::is_alive), it
    /// answers `true` before the process is a zombie.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn exit_begun_with(&self, kernel: &dyn Kernel) -> (Resolved<bool>, UnknownCause) {
        backend::exit_begun(kernel, self.pid, self.key)
    }

    /// `exit_begun_with` on Linux (see the doc there, written for the platforms that have it), reading
    /// through the `/proc` at `proc_dir`, known to be this pid namespace's, as a walk's table's is.
    #[cfg(target_os = "linux")]
    pub(crate) fn exit_begun_in(&self, kernel: &dyn Kernel, proc_dir: &ProcDir) -> (Resolved<bool>, UnknownCause) {
        backend::exit::exit_begun_in(kernel, proc_dir, self.pid, self.key)
    }

    /// Best-effort wall-clock creation time. Lazy and allowed to drift (NTP);
    /// NEVER used for identity. `None` if the process is gone or unavailable. On Linux 6.9+ and on
    /// macOS the time is read when asked, so a reaped process has none. On macOS another user's
    /// process has none either: the kernel shows its start time to its own user and to root only.
    pub fn created_at(&self) -> Option<std::time::SystemTime> {
        self.created_at_with(&HostKernel)
    }

    /// [`created_at`](Self::created_at) through `kernel`: on Linux a `pidfs` id reads the start
    /// time from `/proc`, and macOS reads it by pid.
    pub(crate) fn created_at_with(&self, kernel: &dyn Kernel) -> Option<std::time::SystemTime> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            backend::created_at(kernel, self.pid, self.key)
        }
        #[cfg(windows)]
        {
            let _ = kernel;
            backend::created_at(self.key)
        }
    }
}

#[cfg(windows)]
pub(crate) use backend::peb::{read_peb as windows_read_peb, PebField, StartupRead};
#[cfg(windows)]
pub(crate) use backend::{
    exit_look as windows_exit_look, handle_rights as windows_handle_rights,
    is_access_denied as windows_is_access_denied, open_dropping_refused as windows_open_dropping_refused,
    terminate_held as windows_terminate_held, Look, Opened, Termination,
};

#[cfg(all(windows, test))]
pub(crate) use backend::{close as windows_close, open_classified as windows_open_classified};

#[cfg(all(windows, test))]
pub(crate) use backend::TERMINATE_EXIT_CODE as WINDOWS_TERMINATE_EXIT_CODE;

#[cfg(target_os = "linux")]
pub(crate) use backend::pid_file;

pub(crate) use backend::kernel::{HostKernel, Kernel};

#[cfg(target_os = "macos")]
pub(crate) use backend::clear_errno_and_call;
#[cfg(target_os = "macos")]
pub(crate) use backend::descriptors::{descriptors, DescriptorsOutcome};

#[cfg(unix)]
pub(crate) use backend::group_member;

/// Every read of a pid that is made again logs through this. `change`: what showed that the pid changed holder.
#[cfg(unix)]
pub(crate) fn log_read_again(pid: RawPid, change: impl std::fmt::Display) {
    log::debug!("identity: pid {pid} changed holder during a read ({change}), so it is read again");
}

/// Whom [`group_member`] is asked about.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Candidate {
    /// Whichever process holds this number.
    HolderOf(RawPid),
    /// This process, and no other that holds its number now.
    Process(ProcessId),
}

#[cfg(unix)]
impl Candidate {
    /// The number to read.
    fn pid(self) -> RawPid {
        match self {
            Candidate::HolderOf(pid) => pid,
            Candidate::Process(id) => id.pid,
        }
    }

    /// The key the number's holder must have; `None`: any.
    fn key(self) -> Option<Key> {
        match self {
            Candidate::HolderOf(_) => None,
            Candidate::Process(id) => Some(id.key),
        }
    }
}

/// What [`group_member`] found of a [`Candidate`].
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum GroupRead {
    /// The process `id` is in the group; `system` is macOS's `PROC_FLAG_SYSTEM`, from the same record,
    /// and `false` on Linux.
    Member { id: ProcessId, system: bool },
    /// The process that holds the pid is in another group now.
    Elsewhere,
    /// No process holds the pid, or, for a [`Candidate::Process`], that process does not.
    Gone,
    /// The read failed, as the cause says.
    Unknown(UnknownCause),
}

/// One `waitid` record: the `si_code` and `si_status` of the `siginfo_t`. What `waitid` answers on
/// Linux and macOS, so it is the kernel's answer, beside [`Kernel`].
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) si_code: i32,
    pub(crate) si_status: i32,
}

#[cfg(target_os = "linux")]
pub(crate) use backend::call_error;

#[cfg(target_os = "linux")]
pub(crate) use backend::prove::{prove, Opened, Proof};

#[cfg(target_os = "linux")]
pub(crate) use backend::{HolderChange, OfOpenedOutcome};

#[cfg(target_os = "linux")]
pub(crate) use backend::refusal::{FailedCall, Refusal};

#[cfg(all(target_os = "linux", test))]
pub(crate) use backend::kernel::{PIDFD_GET_INFO_VER0, PIDFD_THREAD};

#[cfg(target_os = "linux")]
pub(crate) use backend::kernel::{pidfd_send_signal, GroupSent, Support};

/// The one kernel a spawn starts with, erased, so the spawn is written once whatever kernel it is
/// given. Its boxes (the child's, the cgroup leaf's, the placement probe's) each own a clone of the
/// `Arc`, which answers as the original. `Kernel` is `Sync`, so the `Arc` is `Send`.
pub(crate) type SpawnKernel = std::sync::Arc<dyn Kernel + Send>;

/// `kernel`, erased into a [`SpawnKernel`]. A spawn calls it once, at its entry.
pub(crate) fn spawn_kernel(kernel: impl Kernel + Send + 'static) -> SpawnKernel {
    std::sync::Arc::new(kernel)
}

#[cfg(test)]
pub(crate) use backend::kernel::fake::FakeKernel;

#[cfg(all(windows, test))]
pub(crate) use backend::kernel::fake::{refusing_the_next_terminate, refusing_the_process_list};

#[cfg(all(target_os = "macos", test))]
pub(crate) use backend::kernel::fake::{exit_record, short_info, short_info_held_by, short_info_with_exit};

#[cfg(all(target_os = "macos", test))]
pub(crate) use backend::{PROC_FLAG_INEXIT, PROC_FLAG_SYSTEM, PROC_FLAG_TRACED};

#[cfg(all(target_os = "linux", test))]
pub(crate) use backend::proc_view::UNREADABLE_STATUS_REASON;

#[cfg(all(target_os = "linux", test))]
pub(crate) use backend::proc_read::ProcOpenFailure;
#[cfg(target_os = "linux")]
pub(crate) use backend::proc_read::{read_own, utf8, FileId, OpenFile, OwnUnreadable, ProcDir, ReadFailure};
#[cfg(target_os = "linux")]
pub(crate) use backend::proc_scan::ProcScan;
#[cfg(target_os = "linux")]
pub(crate) use backend::proc_view::{
    pidfd_numbers, proc_view_in, proc_view_with, Numbering, ProcView, ViewUnreadable, DIVERGED_REASON,
};
#[cfg(all(target_os = "linux", test))]
pub(crate) use backend::proc_view::{pidfd_pid_in, PidfdTarget};
#[cfg(target_os = "linux")]
pub(crate) use backend::Occupant;

/// Why a by-pid read answered `Unknown`, when the read itself knows: on Linux, the unusable
/// `/proc` view it went through or the failed pidfd call. Carried out of the failing read, so the
/// error describes that read and not a second look at a view that may have recovered.
#[derive(Debug, Default)]
pub(crate) struct UnknownCause {
    #[cfg(target_os = "linux")]
    view: Option<ViewUnreadable>,
    /// The failed `pidfd_open`, `pidfs_ino` or `poll` that left the read `Unknown`.
    #[cfg(target_os = "linux")]
    call: Option<FailedCall>,
    /// The refused `openat2` of the `stat` read that left the read `Unknown`.
    #[cfg(target_os = "linux")]
    refusal: Option<Box<Refusal>>,
    /// The `stat` read that failed, beyond absence and refusal, and left the read `Unknown`.
    #[cfg(target_os = "linux")]
    unreadable: Option<Box<backend::pid_file::Unreadable>>,
    /// The `stat` read found the pid's record hidden (`hidepid`), or absent while the pid was held, and that left the
    /// read `Unknown`.
    #[cfg(target_os = "linux")]
    record_hidden: bool,
    /// The failed `proc_pidinfo` read that left the read `Unknown`.
    #[cfg(target_os = "macos")]
    pidinfo: Option<PidinfoFailure>,
    /// The parent whose proof left an ordered read `Unknown`, when that and not the read's own pid
    /// is why.
    parent: Option<RawPid>,
    /// The `NTSTATUS` of the refused process-sequence-number query that left the read `Unknown`.
    #[cfg(windows)]
    sequence_status: Option<windows::Win32::Foundation::NTSTATUS>,
    /// The `NTSTATUS` of the refused creator-pid query that left the read `Unknown`.
    #[cfg(windows)]
    creator_status: Option<windows::Win32::Foundation::NTSTATUS>,
    /// The failed `GetProcessTimes` of a process handle that left the read `Unknown`.
    #[cfg(windows)]
    creation_token: Option<windows::core::Error>,
    /// The candidate's own failed read, when the proof of its parent failed too and decided the
    /// answer ([`Judged::proved`]): kept beside the parent's cause, which this one is.
    candidate: Option<Box<UnknownCause>>,
}

impl UnknownCause {
    /// The pid an `Unknown` ordered read blames when it is not the pid read: the parent whose proof
    /// failed. `None` when the read's own pid is the subject.
    pub(crate) fn blamed_parent(&self) -> Option<RawPid> {
        self.parent
    }

    /// This cause, for a read that failed on proving `parent`.
    fn of_parent(mut self, parent: RawPid) -> UnknownCause {
        self.parent = Some(parent);
        self
    }

    /// This cause, the failed proof of a parent, with the candidate's own failed read `own` kept
    /// beside it.
    fn beside_candidate(mut self, own: UnknownCause) -> UnknownCause {
        self.candidate = Some(Box::new(own));
        self
    }

    /// The candidate's own failed read kept beside this cause, once.
    fn take_candidate(&mut self) -> Option<UnknownCause> {
        self.candidate.take().map(|own| *own)
    }

    /// This cause, for a read whose creator-pid query was refused with `status`.
    #[cfg(windows)]
    pub(crate) fn with_creator_status(mut self, status: windows::Win32::Foundation::NTSTATUS) -> UnknownCause {
        self.creator_status = Some(status);
        self
    }

    /// The cause of a read that a refused process-sequence-number query (`status`) left `Unknown`.
    #[cfg(windows)]
    pub(crate) fn of_sequence_status(status: windows::Win32::Foundation::NTSTATUS) -> UnknownCause {
        UnknownCause {
            sequence_status: Some(status),
            ..UnknownCause::default()
        }
    }

    /// The cause of a read of a process handle whose `GetProcessTimes` failed with `error` and left it
    /// `Unknown`.
    #[cfg(windows)]
    pub(crate) fn of_creation_token_error(error: windows::core::Error) -> UnknownCause {
        UnknownCause {
            creation_token: Some(error),
            ..UnknownCause::default()
        }
    }

    /// The failed pidfd call, when one is why.
    #[cfg(target_os = "linux")]
    pub(crate) fn call(&self) -> Option<FailedCall> {
        self.call
    }

    /// The cause of a read through `/proc` that `view`, when it is `Some`, left `Unknown`.
    #[cfg(target_os = "linux")]
    pub(crate) fn of_view(view: Option<ViewUnreadable>) -> UnknownCause {
        UnknownCause {
            view,
            ..UnknownCause::default()
        }
    }

    /// The cause of a read that a `proc_pidinfo` read failing as `failure` left `Unknown`.
    #[cfg(target_os = "macos")]
    pub(crate) fn of_pidinfo(failure: PidinfoFailure) -> UnknownCause {
        UnknownCause {
            pidinfo: Some(failure),
            ..UnknownCause::default()
        }
    }

    /// The cause of a read that a failed pidfd call left `Unknown`.
    #[cfg(target_os = "linux")]
    pub(crate) fn of_call(call: FailedCall) -> UnknownCause {
        UnknownCause {
            call: Some(call),
            ..UnknownCause::default()
        }
    }

    /// The cause of a read that a hidden or absent `stat` of a held pid left `Unknown`: no error of its own
    /// ([`into_error`](Self::into_error)).
    #[cfg(target_os = "linux")]
    pub(crate) fn of_hidden_record() -> UnknownCause {
        UnknownCause {
            record_hidden: true,
            ..UnknownCause::default()
        }
    }

    /// Whether the read is `Unknown` because the pid's record is hidden ([`of_hidden_record`](Self::of_hidden_record)).
    #[cfg(target_os = "linux")]
    pub(crate) fn is_hidden_record(&self) -> bool {
        self.record_hidden
    }

    /// The cause of a read whose `stat` was refused (`openat2`) and left it `Unknown`.
    #[cfg(target_os = "linux")]
    pub(crate) fn of_refusal(refusal: Refusal) -> UnknownCause {
        UnknownCause {
            refusal: Some(Box::new(refusal)),
            ..UnknownCause::default()
        }
    }

    /// The cause of a read whose `stat` failed as `unreadable` says and left it `Unknown`.
    #[cfg(target_os = "linux")]
    pub(crate) fn of_unreadable(unreadable: backend::pid_file::Unreadable) -> UnknownCause {
        UnknownCause {
            unreadable: Some(Box::new(unreadable)),
            ..UnknownCause::default()
        }
    }

    /// This cause as the [`Refusal`] it is: of the `openat2` that left the view unusable, of a
    /// `pidfd_open`, or of the `stat` read. Any other cause comes back as it was, for
    /// [`into_error`](Self::into_error).
    #[cfg(target_os = "linux")]
    pub(crate) fn into_refusal(mut self) -> Result<Refusal, UnknownCause> {
        let refusal = match (&self.view, &self.call) {
            (Some(view), _) => view.refusal(),
            (None, Some(call)) => call.refusal(),
            (None, None) => self.refusal.take().map(|refusal| *refusal),
        };
        refusal.ok_or(self)
    }

    /// The error for `subject`'s `Unknown` read when the read knows why: [`Error::Unsupported`] for
    /// a refusal ([`into_refusal`](Self::into_refusal)), else [`Error::Unassessable`] with the view's
    /// reason or the errno that failed; on Windows, `Error::Unassessable` naming the failed creation-time
    /// read of a process handle, with its Win32 error as the source, else the refused sequence-number
    /// query, else the refused creator-pid query, with the query's `NTSTATUS` as its source as a Win32
    /// error ([`nt_io_error`](crate::error::nt_io_error)); on macOS, `Error::Unassessable` with the
    /// failed `proc_pidinfo` read as its source. `None` when nothing is known: `hidepid`, a
    /// racing exit, an access denial.
    pub(crate) fn into_error(self, subject: &str) -> Option<crate::error::Error> {
        #[cfg(target_os = "linux")]
        {
            let cause = match self.into_refusal() {
                Ok(refusal) => return Some(refusal.unsupported(format!("identifying {subject}"))),
                Err(cause) => cause,
            };
            match (cause.view, cause.call, cause.unreadable) {
                (Some(why), _, _) => Some(backend::view_error(subject, why)),
                (None, Some(call), _) => Some(backend::call_error(subject, call)),
                (None, None, Some(unreadable)) => Some(backend::unreadable_error(subject, *unreadable)),
                (None, None, None) => None,
            }
        }
        #[cfg(windows)]
        {
            if let Some(failure) = self.creation_token {
                return Some(crate::error::Error::Unassessable {
                    detail: format!("{subject} exists but its creation time could not be read"),
                    source: Some(crate::error::Error::io_cause(crate::error::win32_io_error(failure))),
                });
            }
            let refused = self
                .sequence_status
                .map(|status| ("process sequence number", status))
                .or(self.creator_status.map(|status| ("creator process id", status)));
            refused.map(|(query, status)| crate::error::Error::Unassessable {
                detail: format!("{subject} exists but its {query} query failed"),
                source: Some(crate::error::Error::io_cause(crate::error::nt_io_error(status))),
            })
        }
        #[cfg(target_os = "macos")]
        {
            // `proc_pidinfo` finds the process before it applies its policy, so a refusal is of a
            // process that exists (`proc_pidinfo` in `proc_info.c`).
            self.pidinfo.map(|failure| crate::error::Error::Unassessable {
                detail: format!("{subject} exists but could not be queried"),
                source: Some(crate::error::Error::io_cause(failure.into())),
            })
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            let _ = (self, subject);
            None
        }
    }
}

#[cfg(windows)]
impl ProcessId {
    /// [`of_with`](Self::of_with) for the process `pid` that the caller holds the process handle `held`
    /// of: the start token is read from `held` and the pid is not opened again, so a refused open
    /// (an elevated child's, say) cannot answer. The handle pins the pid, so the read names that
    /// process and needs no check, and it answers [`Resolved::Found`] or [`Resolved::Unknown`], never
    /// `Gone`: the handle shows the process exists, so a failed read is not evidence of absence (the
    /// process may exit mid-query). `held` must be a handle of `pid`, with
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub(crate) fn of_held_with(
        kernel: &dyn Kernel,
        pid: RawPid,
        held: std::os::windows::io::BorrowedHandle<'_>,
    ) -> NumberRead {
        use std::os::windows::io::AsRawHandle;
        let handle = windows::Win32::Foundation::HANDLE(held.as_raw_handle());
        // SAFETY: `held` is a live process handle.
        let held_pid = unsafe { windows::Win32::System::Threading::GetProcessId(handle) };
        debug_assert_eq!(held_pid, pid, "the held handle is of the pid it is read as");
        match windows_identity_from_handle_result(kernel, handle, pid) {
            Ok(id) => (Resolved::Found(id), UnknownCause::default()),
            Err(e) => (Resolved::Unknown, UnknownCause::of_creation_token_error(e)),
        }
    }
}

#[cfg(target_os = "linux")]
impl ProcessId {
    /// The inode of the process's pidfd, when this id is of the `pidfs` kind: the proof of it is
    /// [`prove`].
    pub(crate) fn pidfs_ino(&self) -> Option<u64> {
        match self.key {
            Key::Pidfs(ino) => Some(ino),
            Key::Ticks(_) | Key::ThreadTicks(_) => None,
        }
    }

    /// The id that `pidfd`, a pidfd of the process `pid`, tells by itself: its inode (Linux 6.9 and later). `None`
    /// where pidfds have none; the id is then in `/proc`. Asks nothing by the number.
    pub(crate) fn of_pidfd(
        kernel: &dyn Kernel,
        pid: RawPid,
        pidfd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<Option<ProcessId>, FailedCall> {
        let ino = kernel.pidfs_ino(pidfd).map_err(FailedCall::pidfs_ino)?;
        Ok(ino.map(|ino| ProcessId {
            pid,
            key: Key::Pidfs(ino),
        }))
    }

    /// [`of_with`](Self::of_with) for the child `pid` that the caller holds the pidfd `held` of: the
    /// key is read from `held` and the pid is not opened again. Before Linux 6.9, where `held` has
    /// no inode of its own, it is the `/proc` read by `pid`. The caller checks through `held` that
    /// `pid` still names the child.
    pub(crate) fn of_held_with(kernel: &dyn Kernel, pid: RawPid, held: std::os::fd::BorrowedFd<'_>) -> NumberRead {
        let (read, cause) = backend::of_held(kernel, pid, held);
        (read.map(|key| ProcessId { pid, key }), cause)
    }

    /// [`of_with`](Self::of_with) for the process that has, or had, the number `pid`: `Gone` also once a
    /// thread that leads no group has it.
    pub(crate) fn of_process_with(kernel: &dyn Kernel, pid: RawPid) -> NumberRead {
        let (read, cause) = backend::of_process(kernel, pid);
        (read.map(|key| ProcessId { pid, key }), cause)
    }

    /// [`of_with`](Self::of_with), keeping the pidfd the read opened; see the backend's `of_opened`.
    pub(crate) fn of_opened_with(kernel: &dyn Kernel, pid: RawPid) -> OfOpenedOutcome<ProcessId> {
        match backend::of_opened(kernel, pid) {
            OfOpenedOutcome::Held { id: key, opened } => OfOpenedOutcome::Held {
                id: ProcessId { pid, key },
                opened,
            },
            OfOpenedOutcome::Unopened { liveness } => OfOpenedOutcome::Unopened { liveness },
            OfOpenedOutcome::Gone => OfOpenedOutcome::Gone,
            OfOpenedOutcome::Unknown(cause) => OfOpenedOutcome::Unknown(cause),
            OfOpenedOutcome::Overtaken(change) => OfOpenedOutcome::Overtaken(change),
        }
    }

    /// [`of_with`](Self::of_with), and the process's own `stat` record (its `ppid`, `pgrp`, ...),
    /// read so that it belongs to the identity returned: a `stat` of a later holder of the pid is
    /// never paired with this id. `expected`: see [`of_ordered_with`](Self::of_ordered_with).
    pub(crate) fn of_stat_with(
        kernel: &dyn Kernel,
        pid: RawPid,
        expected: Option<Key>,
    ) -> (Resolved<(ProcessId, Vec<u8>)>, UnknownCause) {
        let (read, cause) = backend::of_stat(kernel, pid, expected);
        (read.map(|(key, stat)| (ProcessId { pid, key }, stat)), cause)
    }

    /// [`exists`](Self::exists), reading through the `/proc` at `proc_dir` instead of
    /// re-resolving `/proc` by path. Only meaningful when that `/proc` is known to describe
    /// this pid's namespace. `Unknown` carries why, when the read knows.
    pub(crate) fn exists_in_explained(&self, kernel: &dyn Kernel, proc_dir: &ProcDir) -> (Existence, UnknownCause) {
        backend::exists_in_explained(kernel, proc_dir, self.pid, self.key)
    }

    /// Whether the pid still holds this process and whether it runs, from one read through the
    /// `/proc` at `proc_dir`, as the `task` it is known to be; see
    /// [`exists_in_explained`](Self::exists_in_explained). Panics for a `Pidfs` id, which its pidfd
    /// proves.
    pub(crate) fn occupant_in(&self, kernel: &dyn Kernel, proc_dir: &ProcDir, task: stat_parse::Task) -> Occupant {
        let (Key::Ticks(ticks) | Key::ThreadTicks(ticks)) = self.key else {
            unreachable!("pid {}: a Pidfs id is proved by its pidfd, not read by pid", self.pid)
        };
        backend::occupant_in(kernel, proc_dir, self.pid, ticks, task)
    }

    /// Whether `kill(pid, 0)` answers `ESRCH`; independent of `/proc`.
    pub(crate) fn signal_says_no_such_process(&self, kernel: &dyn Kernel) -> bool {
        backend::signal_says_no_such_process(kernel, self.pid)
    }
}

/// The `kinfo_proc` ABI, defined once behind the size tripwires in `macos/kinfo.rs`, for the tests
/// that state or read a record.
#[cfg(all(test, target_os = "macos"))]
pub(crate) use backend::kinfo;

/// A kernel under which every by-pid identity read of `pid` answers `Unknown`: an access refusal
/// (`hidepid` on Linux, a sandbox on macOS) for a live pid.
///
/// Linux: a `stat` row for `pid` answering `EACCES`, which fails for every read through the kernel,
/// a table scan's too. macOS: a row refusing every unique-id read of `pid`, so `ppid_of`,
/// `is_running`, `exit_begun` and a process snapshot fail for `pid` too, not only the identity read.
/// A snapshot therefore fails for `pid` first on macOS: a walk or sweep that reads `pid` after its
/// snapshot takes [`unreadable_anchor`].
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn unreadable(pid: RawPid) -> impl Kernel {
    ticks_host(pid).on_read(&format!("{pid}/stat"), Err(libc::EACCES))
}

/// [`unreadable`] for the kernel of a children walk anchored at `pid`: the walk's own reads of the
/// anchor are refused, so the refusal is the anchor's. Linux: the same rows as `unreadable`, whose
/// refusal reaches the anchor's read.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn unreadable_anchor(pid: RawPid) -> impl Kernel {
    unreadable(pid)
}

/// [`unreadable`] for an open by pid, which reads the `stat` only through a pidfd shown to be
/// `pid`'s: Linux states the live process's own pidfd in place of the stand-in.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn unreadable_opened(pid: RawPid) -> impl Kernel {
    let target = rustix::process::Pid::from_raw(pid as i32).expect("a live pid");
    let pidfd =
        rustix::process::pidfd_open(target, rustix::process::PidfdFlags::empty()).expect("the live pid's pidfd");
    FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd)
        .on_read(&format!("{pid}/stat"), Err(libc::EACCES))
}

/// A kernel over the host's that states a host before Linux 6.9 for live `pid` (see
/// [`FakeKernel::live_without_pidfs`]), its pidfd a stand-in that names no process: for a row about
/// the `/proc` path of a read, whatever kernel runs the suite. A row whose kill must pass the pidfd
/// proof gives `live_without_pidfs` the process's own pidfd instead.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn ticks_host(pid: RawPid) -> FakeKernel<'static> {
    let stand_in = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null opens"));
    FakeKernel::over(&HostKernel).live_without_pidfs(pid, stand_in)
}

/// The identity of live `pid` on a host before Linux 6.9: its `starttime`. A forged `Ticks` id
/// would not be the process's own, so this reads it.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn ticks_id(pid: RawPid) -> ProcessId {
    ProcessId::of_with(&ticks_host(pid), pid)
        .0
        .found()
        .expect("a live pid has a starttime")
}

/// [`unreadable`] on macOS: every unique-id read of `pid` is refused (`EPERM`), as a sandbox refuses
/// it, so every read of `pid` that starts with one is too.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn unreadable(pid: RawPid) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel).on_every_unique_info(pid, || UniqRead::Refused(libc::EPERM))
}

/// [`unreadable_anchor`] on macOS: the snapshot reads every pid's parent, `pid`'s too, before the
/// walk or sweep reads `pid` (as its anchor, a candidate or a marker holder), so the first record read
/// of `pid` answers with the host's, and every later one is [`unreadable`]: the refusal is the walk's
/// or the sweep's and not the snapshot's. `pid` must be live.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn unreadable_anchor(pid: RawPid) -> FakeKernel<'static> {
    let (UniqRead::Found(unique), Ok(record)) = (HostKernel.unique_info(pid), HostKernel.short_bsd(pid)) else {
        panic!("pid {pid} is live and has a record");
    };
    unreadable(pid).on_record(pid, unique.unique_id, record)
}

/// [`unreadable_opened`] on macOS: [`unreadable`], since an open by pid holds no descriptor there.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn unreadable_opened(pid: RawPid) -> FakeKernel<'static> {
    unreadable(pid)
}

/// The assert-free identity reads every `exit_only` check uses.
#[cfg(target_os = "macos")]
pub(crate) use backend::{held_by, link, own_unique_id, ExitState, Held, Link, PidinfoFailure, UniqInfo, LAUNCHD};

/// What a unique-id read answers, for the rows a test states.
#[cfg(all(test, target_os = "macos"))]
pub(crate) use backend::UniqRead;

/// What a `proc_pidinfo` read by pid answers when it fails, the error of a [`Kernel`]'s short and BSD
/// info reads.
#[cfg(target_os = "macos")]
pub(crate) use backend::ReadErr;

/// `containment::enumerate::macos`'s parent-pid read: the identity read's own.
#[cfg(target_os = "macos")]
pub(crate) use backend::ppid_of as macos_ppid_of;

/// What an ALREADY-OPEN Windows handle says about an identity. The held handle pins the kernel
/// object, so this is pid-reuse-safe (unlike re-resolving by raw pid).
#[cfg(windows)]
#[derive(Debug)]
pub(crate) enum HandleIdentity {
    /// The handle's creation token matches — it IS this process.
    Same,
    /// The token differs — the pid was recycled; the original is gone.
    Different,
    /// `GetProcessTimes` failed, so nothing was established. Never treat as "gone". Carries
    /// the failure for the same reason `Opened::Denied` does: by the time a caller wants to
    /// report it, `GetLastError` has been overwritten.
    Unreadable(windows::core::Error),
}

/// What `handle` says about `id`, with its creation token read through `kernel`.
#[cfg(windows)]
pub(crate) fn windows_handle_identity(
    kernel: &dyn Kernel,
    handle: windows::Win32::Foundation::HANDLE,
    id: ProcessId,
) -> HandleIdentity {
    match kernel.creation_token(handle) {
        Ok(t) if t == id.key => HandleIdentity::Same,
        Ok(_) => HandleIdentity::Different,
        Err(e) => HandleIdentity::Unreadable(e),
    }
}

/// Build a `ProcessId` from an already-open Windows handle + its pid, reusing the
/// creation-token read (no second `OpenProcess`), keeping the read's error. Forwards to the
/// private backend.
#[cfg(windows)]
pub(crate) fn windows_identity_from_handle_result(
    kernel: &dyn Kernel,
    handle: windows::Win32::Foundation::HANDLE,
    pid: RawPid,
) -> windows::core::Result<ProcessId> {
    backend::windows_identity_from_handle_result(kernel, handle, pid)
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;

#[cfg(all(test, unix))]
#[path = "identity/exit_begun_tests.rs"]
pub(crate) mod exit_begun_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "identity/leader_exit_tests.rs"]
mod leader_exit_tests;
