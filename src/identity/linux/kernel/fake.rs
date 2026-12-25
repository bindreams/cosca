//! A stated-facts [`Kernel`]: the answers its tables hold, and nothing the kernel would do. A call
//! with no row panics, except under [`FakeKernel::over`], which passes it to the real kernel.
//!
//! Rows are plain data: a path or pid is looked up by `==`, and a later row replaces an earlier one.
//! The one exception is the any-pid row, which matches a path of exactly two components: a decimal
//! pid, then the file (`4242/cgroup`). `self/<file>` and `<pid>/task/<tid>/<file>` are not matched.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use super::{GroupSent, Kernel, Support};
use crate::identity::{
    pidfd_pid_in, HostKernel, OpenFile, PidfdTarget, ProcDir, ProcOpenFailure, RawPid, ReadFailure, Record,
};

pub(crate) struct FakeKernel<'a> {
    /// What answers a call the tables have nothing for. `None`: such a call panics.
    real: Option<&'a dyn Kernel>,
    open_proc: Option<Errno>,
    reads: Mutex<Vec<ReadRow>>,
    /// The any-pid rows: a file name and what every read of `<pid>/<file>` answers when no row of
    /// `reads` does. Behind a `Mutex` so a test can state one through `&self` after the kernel is
    /// shared.
    any_pid_reads: Mutex<Vec<AnyPidRow>>,
    /// The generation of the latest any-pid row stated.
    any_pid_generation: AtomicU64,
    /// How many times each path has been read.
    read_counts: Mutex<Vec<(String, usize)>>,
    /// The listing of any `/proc`: the pids, or the call that failed and its raw errno.
    pids: Mutex<Option<Listing>>,
    /// A pid, the number of earlier listings of its threads before the row answers, and the answer.
    tids: Mutex<Vec<TidsRow>>,
    /// A descriptor table (`<pid>/task/<tid>/fd`) and what listing it answers.
    descriptors: Vec<(String, Listing)>,
    /// A descriptor table, a number in it, and the file behind it or the raw errno of the `statx`.
    descriptor_files: Vec<(String, u32, Result<OpenFile, i32>)>,
    share_descriptors: Vec<(RawPid, RawPid, Result<bool, Errno>)>,
    signal_probes: Vec<(Pid, OpenWait, Result<(), Errno>)>,
    /// How many times `signal_probe` has been asked, whoever answered.
    signal_probe_calls: AtomicUsize,
    /// The process-group rows, and the pid of every ask made.
    process_groups: Vec<ProcessGroupRow>,
    process_group_asks: Mutex<Vec<Pid>>,
    pidfd_opens: Mutex<Vec<PidfdOpenRow>>,
    /// The opens to refuse, each once, before `pidfd_opens` answers.
    refused_opens: Mutex<Vec<(Pid, Errno)>>,
    pidfs_inos: Vec<PidfsRow>,
    /// The descriptors this kernel has handed out, so that `pidfs_ino` can tell whose they are.
    opened: Mutex<Vec<Opened>>,
    /// How many times `pidfs_ino` has been asked, whoever answered.
    pidfs_ino_calls: AtomicUsize,
    peeks: Mutex<WaitRows>,
    consumes: Mutex<WaitRows>,
    host_pidfs: Capability<Result<bool, Errno>>,
    pidfs_kept: Capability<Option<bool>>,
    pidfd_info: Capability<Support>,
    pidfd_group_signal: Capability<bool>,
    /// What the first group send answers, before `pidfd_group_signal` answers the rest.
    first_pidfd_group_signal: Mutex<Option<bool>>,
}

/// A capability's stated answer, for every ask. `None`: not stated.
type Capability<T> = Mutex<Option<T>>;

/// A capability stated through `&self` once the kernel is shared. Dropping it restores the answer
/// stated before it.
#[must_use = "the capability is stated as before as soon as this is dropped"]
pub(crate) struct StatedCapability<'k, T> {
    slot: &'k Capability<T>,
    before: Option<T>,
}

impl<T> Drop for StatedCapability<'_, T> {
    fn drop(&mut self) {
        *self.slot.lock().expect("no panic holds the capability") = self.before.take();
    }
}

fn state_capability<T>(slot: &Capability<T>, answer: T) -> StatedCapability<'_, T> {
    let before = slot.lock().expect("no panic holds the capability").replace(answer);
    StatedCapability { slot, before }
}

fn ask_capability<T: Copy>(slot: &Capability<T>, real: impl FnOnce() -> T) -> T {
    let stated = *slot.lock().expect("no panic holds the capability");
    stated.unwrap_or_else(real)
}

/// `waitid` rows, in the order they were stated: a pid, and what one call through a pidfd that names
/// it answers.
type WaitRows = Vec<(u32, Result<Option<Record>, Errno>)>;

/// The first row of `rows` for the process `pidfd` names, which it removes. Each row answers one
/// call. The pidfd's pid is read from the host's `/proc` only when there are rows to match, and a
/// pidfd whose target is reaped matches none.
fn take_wait_row(rows: &Mutex<WaitRows>, pidfd: BorrowedFd<'_>) -> Option<Result<Option<Record>, Errno>> {
    let mut rows = rows.lock().expect("no panic holds the rows");
    if rows.is_empty() {
        return None;
    }
    let pid = match ProcDir::open()
        .map_err(crate::identity::ViewUnreadable::from)
        .and_then(|dir| pidfd_pid_in(&HostKernel, &dir, pidfd))
    {
        Ok(PidfdTarget::Pid(pid)) => pid,
        Ok(PidfdTarget::Reaped) => return None,
        Err(why) => panic!("FakeKernel could not read the pid of a pidfd it holds rows for: {why:?}"),
    };
    let at = rows.iter().position(|(row, _)| *row == pid)?;
    Some(rows.remove(at).1)
}

/// The call of a read or listing that a row's errno answers for.
#[derive(Clone, Copy)]
enum ReadCall {
    Open,
    Read,
}

impl ReadCall {
    fn failure(self, errno: i32) -> ReadFailure {
        let error = io::Error::from_raw_os_error(errno);
        match self {
            ReadCall::Open => ReadFailure::Open(error),
            ReadCall::Read => ReadFailure::Read(error),
        }
    }
}

/// What a read row answers: the bytes, or the call that failed and its raw errno.
type ReadAnswer = Result<Vec<u8>, (ReadCall, i32)>;

/// What `hidepid` does to another user's task: its `cgroup` open fails with `ENOENT`.
const HIDEPID_ROW: (&str, Result<&[u8], i32>) = ("cgroup", Err(libc::ENOENT));

/// An any-pid row: the file, the generation that stated it, and the answer.
type AnyPidRow = (String, u64, ReadAnswer);

/// An any-pid row stated through [`FakeKernel::state_every_pid_read`]. Dropping it restores the
/// file's earlier row (none, a builder's, or an outer guard's). Guards drop innermost first.
#[must_use = "the row is replaced by the one before it when this is dropped"]
pub(crate) struct StatedRow<'k, 'a> {
    kernel: &'k FakeKernel<'a>,
    file: String,
    generation: u64,
    before: Option<(u64, ReadAnswer)>,
}

impl Drop for StatedRow<'_, '_> {
    fn drop(&mut self) {
        let current = self.kernel.replace_any_pid_row(&self.file, self.before.take());
        debug_assert!(
            current.is_some_and(|(generation, _)| generation == self.generation),
            "a stated any-pid row is dropped while it is still the file's row: guards drop innermost first"
        );
    }
}

/// What a listing answers: the ids, or the call that failed and its raw errno.
type Listing = Result<Vec<u32>, (ReadCall, i32)>;

/// A read row: the path, the number of earlier reads of it before the row answers, and the answer.
type ReadRow = (String, usize, ReadAnswer);

/// A thread listing row: the pid, the number of earlier listings of its threads before the row answers,
/// and the answer (`Err` as for a read row).
type TidsRow = (u32, usize, Listing);

/// A process-group row: the pid, the number of earlier asks for it before the row answers, and the answer.
type ProcessGroupRow = (Pid, usize, Result<libc::pid_t, Errno>);

/// A `pidfd_open` row: the pid, the flags it answers (`None`: any), what it waits for, and the answer.
type PidfdOpenRow = (Pid, Option<PidfdFlags>, OpenWait, PidfdRow);

/// A `pidfs_ino` row: the pid, what it waits for, and the answer.
type PidfsRow = (Pid, OpenWait, Result<Option<u64>, Errno>);

/// Which opens of its pid a row (or, for `pidfs_ino`, their pidfds; for `signal_probe`, the probes)
/// answers for. A waiting row beats a plain one once its wait is over.
enum OpenWait {
    /// Every open.
    None,
    /// The opens after this path was read this many times.
    Read(String, usize),
    /// The opens after this many earlier opens of the pid.
    Opens(usize),
}

impl OpenWait {
    /// Whether an open made when the paths had been read `reads` times, after `earlier_opens` opens
    /// of the pid, is past this wait. `None` is never over: plain rows are the fallback.
    fn is_over(&self, reads: &[(String, usize)], earlier_opens: usize) -> bool {
        match self {
            OpenWait::None => false,
            OpenWait::Read(path, times) => reads.iter().any(|(p, n)| p == path && n >= times),
            OpenWait::Opens(earlier) => earlier_opens >= *earlier,
        }
    }
}

/// A pidfd this kernel opened: its number, the pid, how many times each path had been read then, and
/// how many opens of the pid came before it.
struct Opened {
    fd: RawFd,
    pid: Pid,
    reads: Vec<(String, usize)>,
    earlier_opens: usize,
}

/// What a `pidfd_open` row answers, on every call.
enum PidfdRow {
    Errno(Errno),
    /// The first call hands out the test's own fd, whose number the test may have stated rows
    /// about; each later one a duplicate of it.
    Fd {
        first: Mutex<Option<OwnedFd>>,
        spare: OwnedFd,
    },
}

impl<'a> FakeKernel<'a> {
    /// A kernel with no rows.
    pub(crate) fn new() -> Self {
        FakeKernel {
            real: None,
            open_proc: None,
            reads: Mutex::new(Vec::new()),
            any_pid_reads: Mutex::new(Vec::new()),
            any_pid_generation: AtomicU64::new(0),
            read_counts: Mutex::new(Vec::new()),
            pids: Mutex::new(None),
            tids: Mutex::new(Vec::new()),
            descriptors: Vec::new(),
            descriptor_files: Vec::new(),
            share_descriptors: Vec::new(),
            signal_probes: Vec::new(),
            signal_probe_calls: AtomicUsize::new(0),
            process_groups: Vec::new(),
            process_group_asks: Mutex::new(Vec::new()),
            pidfd_opens: Mutex::new(Vec::new()),
            refused_opens: Mutex::new(Vec::new()),
            pidfs_inos: Vec::new(),
            opened: Mutex::new(Vec::new()),
            pidfs_ino_calls: AtomicUsize::new(0),
            peeks: Mutex::new(Vec::new()),
            consumes: Mutex::new(Vec::new()),
            host_pidfs: Mutex::new(None),
            pidfs_kept: Mutex::new(None),
            pidfd_info: Mutex::new(None),
            pidfd_group_signal: Mutex::new(None),
            first_pidfd_group_signal: Mutex::new(None),
        }
    }

    /// Every [`host_pidfs`](Kernel::host_pidfs) answers `answer`.
    pub(crate) fn on_host_pidfs(self, answer: Result<bool, Errno>) -> Self {
        *self.host_pidfs.lock().expect("no panic holds the capability") = Some(answer);
        self
    }

    /// [`pidfs_kept`](Kernel::pidfs_kept) answers `kept`.
    pub(crate) fn on_pidfs_kept(self, kept: Option<bool>) -> Self {
        *self.pidfs_kept.lock().expect("no panic holds the capability") = Some(kept);
        self
    }

    /// Every [`pidfd_info`](Kernel::pidfd_info) answers `answer`.
    pub(crate) fn on_pidfd_info(self, answer: Support) -> Self {
        *self.pidfd_info.lock().expect("no panic holds the capability") = Some(answer);
        self
    }

    /// [`on_pidfd_info`](Self::on_pidfd_info) after the kernel is shared.
    pub(crate) fn state_pidfd_info(&self, answer: Support) -> StatedCapability<'_, Support> {
        state_capability(&self.pidfd_info, answer)
    }

    /// The kernel keeps `present` as whether it takes `PIDFD_SIGNAL_PROCESS_GROUP`: every send with the
    /// flag is made, and its answer is its own, or none is, and the group goes by its number.
    pub(crate) fn on_pidfd_group_signal(self, present: bool) -> Self {
        *self.pidfd_group_signal.lock().expect("no panic holds the capability") = Some(present);
        self
    }

    /// The first send with `PIDFD_SIGNAL_PROCESS_GROUP` answers as [`on_pidfd_group_signal`](Self::on_pidfd_group_signal)
    /// would with `present`; every later one as that states.
    pub(crate) fn on_first_pidfd_group_signal(self, present: bool) -> Self {
        *self
            .first_pidfd_group_signal
            .lock()
            .expect("no panic holds the capability") = Some(present);
        self
    }

    /// The next peek through a pidfd that names `pid` answers `answer`: `Ok(None)` is a child that
    /// has not exited. A peek of another process's pidfd is not this row's.
    pub(crate) fn on_peek(self, pid: u32, answer: Result<Option<Record>, Errno>) -> Self {
        self.state_peek(pid, answer);
        self
    }

    /// [`on_peek`](Self::on_peek) after the kernel is shared: for a child whose pid the test learns
    /// only once the spawn under test has made it.
    pub(crate) fn state_peek(&self, pid: u32, answer: Result<Option<Record>, Errno>) {
        self.peeks.lock().expect("no panic holds the rows").push((pid, answer));
    }

    /// The next consume through a pidfd that names `pid` answers `answer`, and takes nothing from the
    /// real process.
    pub(crate) fn on_consume(self, pid: u32, answer: Result<Option<Record>, Errno>) -> Self {
        self.consumes
            .lock()
            .expect("no panic holds the rows")
            .push((pid, answer));
        self
    }

    /// How many stated peek rows have not answered yet.
    pub(crate) fn peeks_left(&self) -> usize {
        self.peeks.lock().expect("no panic holds the rows").len()
    }

    /// Whether every stated peek, consume and refused-open row has answered.
    pub(crate) fn all_rows_taken(&self) -> bool {
        self.peeks_left() == 0
            && self.refused_opens.lock().expect("no panic holds the rows").is_empty()
            && self.consumes.lock().expect("no panic holds the rows").is_empty()
    }

    /// How many times the kernel has been asked for a pidfd's `pidfs_ino`: an identity read of a
    /// held pidfd, whose pid no row can name beforehand, asks it.
    pub(crate) fn pidfs_ino_calls(&self) -> usize {
        self.pidfs_ino_calls.load(Ordering::Relaxed)
    }

    /// How many times `path` has been read, whoever answered.
    pub(crate) fn reads_of(&self, path: &str) -> usize {
        let counts = self.read_counts.lock().expect("no panic holds the counts");
        counts.iter().find(|(p, _)| p == path).map_or(0, |(_, n)| *n)
    }

    /// How many times `kill(pid, 0)` has been asked, whoever answered.
    pub(crate) fn signal_probes_made(&self) -> usize {
        self.signal_probe_calls.load(Ordering::Relaxed)
    }

    /// How many pidfds `pidfd_open` has handed out, whoever answered.
    pub(crate) fn pidfds_opened(&self) -> usize {
        self.opened.lock().expect("no panic holds the opens").len()
    }

    /// A kernel that answers its rows and passes every other call to `real`.
    pub(crate) fn over(real: &'a dyn Kernel) -> Self {
        FakeKernel {
            real: Some(real),
            ..Self::new()
        }
    }

    /// A kernel over `real` whose `/proc` is this namespace's own and lists `pid` alone, and whose
    /// `stat` read of it fails with the raw `errno`: what a whole-table scan meets in one pid.
    pub(crate) fn listing_unreadable_pid(real: &'a dyn Kernel, pid: u32, errno: i32) -> Self {
        Self::over(real)
            .same_view()
            .on_pids(Ok(&[pid]))
            .on_read(&format!("{pid}/stat"), Err(errno))
    }

    /// Reading `path` under any `/proc` answers `answer`: the bytes, or the raw errno of its
    /// `openat2`. For a symlink the bytes are its target.
    pub(crate) fn on_read(self, path: &str, answer: Result<&[u8], i32>) -> Self {
        self.on_read_after(path, 0, answer)
    }

    /// A kernel over `real` whose `/proc` refuses every task's `cgroup` as `hidepid` does a task of
    /// another user: `ENOENT`.
    pub(crate) fn hidepid(real: &'a dyn Kernel) -> Self {
        let (file, answer) = HIDEPID_ROW;
        Self::over(real).on_every_pid_read(file, answer)
    }

    /// [`hidepid`](Self::hidepid)'s row, after the kernel is shared; see
    /// [`state_every_pid_read`](Self::state_every_pid_read).
    pub(crate) fn hide_every_pid_cgroup(&self) -> StatedRow<'_, 'a> {
        let (file, answer) = HIDEPID_ROW;
        self.state_every_pid_read(file, answer)
    }

    /// Reading `file` of any pid under any `/proc` answers `answer`: the bytes, or the raw errno of
    /// its `openat2`. A row for one path ([`on_read`](Self::on_read)) answers before it. A test that
    /// cannot name a pid beforehand (a forked probe's) states this row.
    pub(crate) fn on_every_pid_read(self, file: &str, answer: Result<&[u8], i32>) -> Self {
        self.state_any_pid_row(file, answer);
        self
    }

    /// [`on_every_pid_read`](Self::on_every_pid_read) after the kernel is shared; the row is
    /// restored when the returned guard is dropped.
    pub(crate) fn state_every_pid_read(&self, file: &str, answer: Result<&[u8], i32>) -> StatedRow<'_, 'a> {
        let (generation, before) = self.state_any_pid_row(file, answer);
        StatedRow {
            kernel: self,
            file: file.to_owned(),
            generation,
            before,
        }
    }

    /// Makes `answer` the file's any-pid row. Returns its generation and the row replaced.
    fn state_any_pid_row(&self, file: &str, answer: Result<&[u8], i32>) -> (u64, Option<(u64, ReadAnswer)>) {
        let generation = self.any_pid_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let answer = answer.map(<[u8]>::to_vec).map_err(|errno| (ReadCall::Open, errno));
        (generation, self.replace_any_pid_row(file, Some((generation, answer))))
    }

    /// `None` removes the row. Returns the row replaced.
    fn replace_any_pid_row(&self, file: &str, row: Option<(u64, ReadAnswer)>) -> Option<(u64, ReadAnswer)> {
        debug_assert!(
            !file.is_empty() && !file.contains('/'),
            "an any-pid row names a file, not a path"
        );
        let mut rows = self.any_pid_reads.lock().expect("no panic holds the rows");
        let before = rows
            .iter()
            .position(|(f, ..)| f == file)
            .map(|at| rows.remove(at))
            .map(|(_, generation, answer)| (generation, answer));
        if let Some((generation, answer)) = row {
            rows.push((file.to_owned(), generation, answer));
        }
        before
    }

    /// Reading `path` under any `/proc` opens it, and its `read(2)` (a symlink's `readlinkat`) fails
    /// with the raw `errno`.
    pub(crate) fn on_read_failing_after_open(self, path: &str, errno: i32) -> Self {
        self.push_read(path, 0, Err((ReadCall::Read, errno)));
        self
    }

    /// From the read of `path` that follows `earlier_reads` reads of it, answers `answer`, as
    /// [`on_read`](Self::on_read) does. Of the rows whose count has been reached, the one with the
    /// highest count wins.
    pub(crate) fn on_read_after(self, path: &str, earlier_reads: usize, answer: Result<&[u8], i32>) -> Self {
        self.push_read(
            path,
            earlier_reads,
            answer.map(<[u8]>::to_vec).map_err(|errno| (ReadCall::Open, errno)),
        );
        self
    }

    /// [`on_read`](Self::on_read) after the kernel is shared.
    pub(crate) fn state_read(&self, path: &str, answer: Result<&[u8], i32>) {
        self.push_read(
            path,
            0,
            answer.map(<[u8]>::to_vec).map_err(|errno| (ReadCall::Open, errno)),
        );
    }

    fn push_read(&self, path: &str, earlier_reads: usize, answer: ReadAnswer) {
        self.reads
            .lock()
            .expect("no panic holds the rows")
            .push((path.to_owned(), earlier_reads, answer));
    }

    /// Listing any `/proc` answers `answer`: the pids, or the raw errno of its `openat2`.
    pub(crate) fn on_pids(self, answer: Result<&[u32], i32>) -> Self {
        self.state_pids(answer);
        self
    }

    /// [`on_pids`](Self::on_pids) after the kernel is shared.
    pub(crate) fn state_pids(&self, answer: Result<&[u32], i32>) {
        *self.pids.lock().expect("no panic holds the rows") =
            Some(answer.map(<[u32]>::to_vec).map_err(|errno| (ReadCall::Open, errno)));
    }

    /// Listing any `/proc` opens it, and the listing itself (the directory's setup, or `getdents64`)
    /// fails with the raw `errno`.
    pub(crate) fn on_pids_failing_after_open(self, errno: i32) -> Self {
        *self.pids.lock().expect("no panic holds the rows") = Some(Err((ReadCall::Read, errno)));
        self
    }

    /// Listing the threads of `pid` answers `answer`: the thread ids, or the raw errno of the
    /// `openat2` of its `task` directory.
    pub(crate) fn on_tids(self, pid: u32, answer: Result<&[u32], i32>) -> Self {
        self.on_tids_after(pid, 0, answer)
    }

    /// From the listing of `pid`'s threads that follows `earlier_lists` listings of them, answers
    /// `answer`, as [`on_tids`](Self::on_tids) does. Of the rows whose count has been reached, the one
    /// with the highest count wins.
    pub(crate) fn on_tids_after(self, pid: u32, earlier_lists: usize, answer: Result<&[u32], i32>) -> Self {
        self.push_tids(
            pid,
            earlier_lists,
            answer.map(<[u32]>::to_vec).map_err(|errno| (ReadCall::Open, errno)),
        );
        self
    }

    /// [`on_tids`](Self::on_tids) after the kernel is shared.
    pub(crate) fn state_tids(&self, pid: u32, answer: Result<&[u32], i32>) {
        self.push_tids(
            pid,
            0,
            answer.map(<[u32]>::to_vec).map_err(|errno| (ReadCall::Open, errno)),
        );
    }

    fn push_tids(&self, pid: u32, earlier_lists: usize, answer: Listing) {
        self.tids
            .lock()
            .expect("no panic holds the rows")
            .push((pid, earlier_lists, answer));
    }

    /// Listing the threads of `pid` opens its `task` directory, and the listing itself fails with the
    /// raw `errno`.
    pub(crate) fn on_tids_failing_after_open(self, pid: u32, errno: i32) -> Self {
        self.push_tids(pid, 0, Err((ReadCall::Read, errno)));
        self
    }

    /// Listing the descriptor table `table` answers `answer`: the numbers, or the raw errno of its
    /// `openat2`.
    pub(crate) fn on_descriptors(mut self, table: &str, answer: Result<&[u32], i32>) -> Self {
        let answer = answer.map(<[u32]>::to_vec).map_err(|errno| (ReadCall::Open, errno));
        self.descriptors.push((table.to_owned(), answer));
        self
    }

    /// Listing the descriptor table `table` opens it, and the listing itself fails with the raw `errno`.
    pub(crate) fn on_descriptors_failing_after_open(mut self, table: &str, errno: i32) -> Self {
        self.descriptors.push((table.to_owned(), Err((ReadCall::Read, errno))));
        self
    }

    /// The file behind descriptor `fd` of `table` is `answer`, or the raw errno of its `statx`.
    pub(crate) fn on_descriptor_file(mut self, table: &str, fd: u32, answer: Result<OpenFile, i32>) -> Self {
        self.descriptor_files.push((table.to_owned(), fd, answer));
        self
    }

    /// Whether the threads `a` and `b`, in this order, share a descriptor table is `answer`.
    pub(crate) fn on_share_descriptors(mut self, a: RawPid, b: RawPid, answer: Result<bool, Errno>) -> Self {
        self.share_descriptors.push((a, b, answer));
        self
    }

    /// `self/status` shows the pid in one namespace: `/proc` is this namespace's own.
    pub(crate) fn same_view(self) -> Self {
        self.on_read("self/status", Ok(b"NSpid:\t4242\n"))
    }

    /// `self/status` shows the pid in two namespaces: `/proc` is an outer namespace's.
    pub(crate) fn diverged_view(self) -> Self {
        self.diverged_view_after(0)
    }

    /// [`diverged_view`](Self::diverged_view) from the read of `self/status` that follows
    /// `earlier_reads` reads of it.
    pub(crate) fn diverged_view_after(self, earlier_reads: usize) -> Self {
        self.on_read_after("self/status", earlier_reads, Ok(b"NSpid:\t4242\t1\n"))
    }

    /// `self/status` cannot be read (`EIO`).
    pub(crate) fn unreadable_view(self) -> Self {
        self.unreadable_view_after(0)
    }

    /// [`unreadable_view`](Self::unreadable_view) from the read of `self/status` that follows
    /// `earlier_reads` reads of it.
    pub(crate) fn unreadable_view_after(self, earlier_reads: usize) -> Self {
        self.on_read_after("self/status", earlier_reads, Err(libc::EIO))
    }

    /// `kill(target, 0)` answers `answer`.
    pub(crate) fn on_signal_probe(mut self, target: Pid, answer: Result<(), Errno>) -> Self {
        self.signal_probes.push((target, OpenWait::None, answer));
        self
    }

    /// [`on_signal_probe`](Self::on_signal_probe) for the probes of `target` after `path` was read
    /// `reads` times: from then on this row answers in place of the plain one.
    pub(crate) fn on_signal_probe_after_reads(
        mut self,
        target: Pid,
        path: &str,
        reads: usize,
        answer: Result<(), Errno>,
    ) -> Self {
        self.signal_probes
            .push((target, OpenWait::Read(path.to_owned(), reads), answer));
        self
    }

    /// `getpgid(pid)` answers `answer`.
    pub(crate) fn on_process_group(self, pid: u32, answer: Result<libc::pid_t, Errno>) -> Self {
        self.on_process_group_after(pid, 0, answer)
    }

    /// From the ask for `pid`'s process group that follows `earlier_asks` asks for it, answers `answer`. Of
    /// the rows whose count has been reached, the one with the highest count wins.
    pub(crate) fn on_process_group_after(
        mut self,
        pid: u32,
        earlier_asks: usize,
        answer: Result<libc::pid_t, Errno>,
    ) -> Self {
        self.process_groups.push((Self::target(pid), earlier_asks, answer));
        self
    }

    /// `pidfd_open` of `pid`, with any flags, answers `answer` on every call. An fd the test opened
    /// itself is handed out as it is on the first call, and as a duplicate of it on each later one.
    pub(crate) fn on_pidfd_open(self, pid: u32, answer: Result<OwnedFd, Errno>) -> Self {
        self.pidfd_open_row(pid, None, OpenWait::None, answer)
    }

    /// [`on_pidfd_open`](Self::on_pidfd_open) after the kernel is shared.
    pub(crate) fn state_pidfd_open(&self, pid: u32, answer: Result<OwnedFd, Errno>) {
        self.push_pidfd_open(pid, None, OpenWait::None, answer);
    }

    /// [`on_pidfd_open`](Self::on_pidfd_open) for opens with exactly `flags`.
    pub(crate) fn on_pidfd_open_flags(self, pid: u32, flags: PidfdFlags, answer: Result<OwnedFd, Errno>) -> Self {
        self.pidfd_open_row(pid, Some(flags), OpenWait::None, answer)
    }

    /// [`on_pidfd_open`](Self::on_pidfd_open) for the opens of `pid` after `path` was read `reads`
    /// times: from then on this row answers in place of the plain one.
    pub(crate) fn on_pidfd_open_after_reads(
        self,
        pid: u32,
        path: &str,
        reads: usize,
        answer: Result<OwnedFd, Errno>,
    ) -> Self {
        self.pidfd_open_row(pid, None, OpenWait::Read(path.to_owned(), reads), answer)
    }

    /// [`on_pidfd_open_flags`](Self::on_pidfd_open_flags) for the opens of `pid` after `earlier_opens`
    /// opens of it: from then on this row answers in place of the plain one.
    pub(crate) fn on_pidfd_open_flags_after_opens(
        self,
        pid: u32,
        flags: PidfdFlags,
        earlier_opens: usize,
        answer: Result<OwnedFd, Errno>,
    ) -> Self {
        self.pidfd_open_row(pid, Some(flags), OpenWait::Opens(earlier_opens), answer)
    }

    /// One `pidfd_open` of `pid` fails with `errno`: the next that no earlier call of this refuses. The opens after
    /// it answer as the other rows state.
    pub(crate) fn refuse_next_pidfd_open(&self, pid: u32, errno: Errno) {
        self.refused_opens
            .lock()
            .expect("no panic holds the rows")
            .push((Self::target(pid), errno));
    }

    fn pidfd_open_row(
        self,
        pid: u32,
        flags: Option<PidfdFlags>,
        wait: OpenWait,
        answer: Result<OwnedFd, Errno>,
    ) -> Self {
        self.push_pidfd_open(pid, flags, wait, answer);
        self
    }

    fn push_pidfd_open(&self, pid: u32, flags: Option<PidfdFlags>, wait: OpenWait, answer: Result<OwnedFd, Errno>) {
        let target = Self::target(pid);
        let row = match answer {
            Ok(fd) => PidfdRow::Fd {
                spare: fd.try_clone().expect("the row's fd duplicates"),
                first: Mutex::new(Some(fd)),
            },
            Err(errno) => PidfdRow::Errno(errno),
        };
        self.pidfd_opens
            .lock()
            .expect("no panic holds the rows")
            .push((target, flags, wait, row));
    }

    /// A pidfd this kernel opened for `pid` has `pidfs_ino` `answer`: `Some(inode)` on pidfs, `None`
    /// on a kernel whose pidfds have none, or an errno.
    pub(crate) fn on_pidfs_ino(mut self, pid: u32, answer: Result<Option<u64>, Errno>) -> Self {
        self.pidfs_inos.push((Self::target(pid), OpenWait::None, answer));
        self
    }

    /// [`on_pidfs_ino`](Self::on_pidfs_ino) for the pidfds of `pid` opened after `path` was read
    /// once: from then on this row answers in place of the plain one.
    pub(crate) fn on_pidfs_ino_after_read(mut self, pid: u32, path: &str, answer: Result<Option<u64>, Errno>) -> Self {
        self.pidfs_inos
            .push((Self::target(pid), OpenWait::Read(path.to_owned(), 1), answer));
        self
    }

    /// [`on_pidfs_ino`](Self::on_pidfs_ino) for the pidfds of `pid` opened after `earlier_opens`
    /// opens of it: from then on this row answers in place of the plain one.
    pub(crate) fn on_pidfs_ino_after_opens(
        mut self,
        pid: u32,
        earlier_opens: usize,
        answer: Result<Option<u64>, Errno>,
    ) -> Self {
        self.pidfs_inos
            .push((Self::target(pid), OpenWait::Opens(earlier_opens), answer));
        self
    }

    /// Live `pid` on a host before Linux 6.9: the host keeps that its pidfds are not pidfs, and
    /// `pid`'s opens as `pidfd` and has no inode of its own, so the process is told by its `/proc`
    /// `starttime`. Rows of its own that follow replace these.
    ///
    /// `pidfd` is what a send or a poll reaches: a stand-in (`/dev/null`, which polls readable and so reads
    /// as an exited process's) fits a row that stops before either. A row about whom a signal hits passes
    /// the process's own pidfd. A row about whether it runs passes that or a pipe, which polls as an exited
    /// process's once its writer is gone.
    pub(crate) fn live_without_pidfs(self, pid: u32, pidfd: OwnedFd) -> Self {
        self.on_pidfs_kept(Some(false))
            .on_pidfd_open(pid, Ok(pidfd))
            .on_pidfs_ino(pid, Ok(None))
    }

    fn target(pid: u32) -> Pid {
        Pid::from_raw(pid as i32).expect("a row names a positive pid")
    }

    /// Opening `/proc` fails as its `openat2` answering `errno`.
    pub(crate) fn open_proc_fails(mut self, errno: Errno) -> Self {
        self.open_proc = Some(errno);
        self
    }

    /// Notes a read of `path` and returns how many reads of it came before.
    fn count_read(&self, path: &str) -> usize {
        let mut counts = self.read_counts.lock().expect("no panic holds the counts");
        match counts.iter_mut().find(|(p, _)| p == path) {
            Some((_, n)) => {
                *n += 1;
                *n - 1
            }
            None => {
                counts.push((path.to_owned(), 1));
                0
            }
        }
    }

    /// The read row that answers a read or readlink of `path`, if any.
    fn answer(&self, path: &str) -> Option<Result<Vec<u8>, ReadFailure>> {
        let earlier = self.count_read(path);
        let answered = |answer: &ReadAnswer| match answer {
            Ok(bytes) => Ok(bytes.clone()),
            Err((call, errno)) => Err(call.failure(*errno)),
        };
        let stated = {
            let reads = self.reads.lock().expect("no panic holds the rows");
            reads
                .iter()
                .filter(|(p, from, _)| p == path && *from <= earlier)
                .max_by_key(|(_, from, _)| *from)
                .map(|(_, _, answer)| answered(answer))
        };
        if let Some(answer) = stated {
            return Some(answer);
        }
        let (pid, file) = path.split_once('/')?;
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let rows = self.any_pid_reads.lock().expect("no panic holds the rows");
        rows.iter()
            .find(|(f, ..)| f == file)
            .map(|(_, _, answer)| answered(answer))
    }

    fn real(&self, call: &str) -> &'a dyn Kernel {
        self.real.unwrap_or_else(|| panic!("FakeKernel has no row for {call}"))
    }
}

impl Kernel for FakeKernel<'_> {
    fn pidfd_open(&self, target: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
        {
            let mut refused = self.refused_opens.lock().expect("no panic holds the rows");
            if let Some(at) = refused.iter().position(|(pid, _)| *pid == target) {
                return Err(refused.remove(at).1);
            }
        }
        let reads = self.read_counts.lock().expect("no panic holds the counts").clone();
        let mut opens = self.opened.lock().expect("no panic holds the opens");
        let earlier_opens = opens.iter().filter(|o| o.pid == target).count();
        let pidfd_opens = self.pidfd_opens.lock().expect("no panic holds the rows");
        let rows = || {
            pidfd_opens
                .iter()
                .rev()
                .filter(|(p, row_flags, _, _)| *p == target && row_flags.is_none_or(|f| f == flags))
        };
        let row = rows()
            .find(|(_, _, wait, _)| wait.is_over(&reads, earlier_opens))
            .or_else(|| rows().find(|(_, _, wait, _)| matches!(wait, OpenWait::None)));
        let opened = match row {
            Some((_, _, _, PidfdRow::Errno(errno))) => return Err(*errno),
            Some((_, _, _, PidfdRow::Fd { first, spare })) => {
                let first = first.lock().expect("no panic holds the row").take();
                first.unwrap_or_else(|| spare.try_clone().expect("the row's fd duplicates"))
            }
            None => self
                .real(&format!("pidfd_open of {target:?}"))
                .pidfd_open(target, flags)?,
        };
        opens.push(Opened {
            fd: opened.as_raw_fd(),
            pid: target,
            reads,
            earlier_opens,
        });
        Ok(opened)
    }

    fn pidfs_ino(&self, fd: BorrowedFd<'_>) -> Result<Option<u64>, Errno> {
        self.pidfs_ino_calls.fetch_add(1, Ordering::Relaxed);
        let raw = fd.as_raw_fd();
        let opened = self.opened.lock().expect("no panic holds the opens");
        let Some(open) = opened.iter().rev().find(|o| o.fd == raw) else {
            return self.real("pidfs_ino of a descriptor it did not open").pidfs_ino(fd);
        };
        let rows = || self.pidfs_inos.iter().rev().filter(|(p, _, _)| *p == open.pid);
        let row = rows()
            .find(|(_, wait, _)| wait.is_over(&open.reads, open.earlier_opens))
            .or_else(|| rows().find(|(_, wait, _)| matches!(wait, OpenWait::None)));
        match row {
            Some((_, _, answer)) => *answer,
            None => self.real(&format!("pidfs_ino of {:?}", open.pid)).pidfs_ino(fd),
        }
    }

    fn host_pidfs(&self, fd: BorrowedFd<'_>) -> Result<bool, Errno> {
        ask_capability(&self.host_pidfs, || self.real("host_pidfs").host_pidfs(fd))
    }

    fn pidfs_kept(&self) -> Option<bool> {
        ask_capability(&self.pidfs_kept, || self.real("pidfs_kept").pidfs_kept())
    }

    fn open_proc(&self) -> Result<ProcDir, ProcOpenFailure> {
        match self.open_proc {
            Some(errno) => Err(ProcOpenFailure::opening(errno)),
            None => self.real("open_proc").open_proc(),
        }
    }

    fn read(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        self.answer(path)
            .unwrap_or_else(|| self.real(&format!("read of {path}")).read(dir, path))
    }

    fn read_link(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        self.answer(path)
            .unwrap_or_else(|| self.real(&format!("read_link of {path}")).read_link(dir, path))
    }

    fn pids(&self, dir: &ProcDir) -> Result<Vec<u32>, ReadFailure> {
        match &*self.pids.lock().expect("no panic holds the rows") {
            Some(Ok(pids)) => Ok(pids.clone()),
            Some(Err((call, errno))) => Err(call.failure(*errno)),
            None => self.real("pids").pids(dir),
        }
    }

    fn tids(&self, dir: &ProcDir, pid: u32) -> Result<Vec<u32>, ReadFailure> {
        let earlier = self.count_read(&format!("{pid}/task"));
        let row = {
            let tids = self.tids.lock().expect("no panic holds the rows");
            tids.iter()
                .filter(|(p, from, _)| *p == pid && *from <= earlier)
                .max_by_key(|(_, from, _)| *from)
                .map(|(_, _, answer)| answer.clone())
        };
        match row {
            Some(Ok(tids)) => Ok(tids),
            Some(Err((call, errno))) => Err(call.failure(errno)),
            None => self.real(&format!("tids of {pid}")).tids(dir, pid),
        }
    }

    fn descriptors(&self, dir: &ProcDir, table: &str) -> Result<Vec<u32>, ReadFailure> {
        self.count_read(table);
        match self.descriptors.iter().rev().find(|(t, _)| t == table) {
            Some((_, answer)) => answer.clone().map_err(|(call, errno)| call.failure(errno)),
            None => self.real(&format!("descriptors of {table}")).descriptors(dir, table),
        }
    }

    fn descriptor_file(&self, dir: &ProcDir, table: &str, fd: u32) -> Result<OpenFile, ReadFailure> {
        let row = self
            .descriptor_files
            .iter()
            .rev()
            .find(|(t, n, _)| t == table && *n == fd);
        match row {
            Some((_, _, answer)) => answer.map_err(|errno| ReadCall::Read.failure(errno)),
            None => self
                .real(&format!("descriptor_file of {table}/{fd}"))
                .descriptor_file(dir, table, fd),
        }
    }

    fn share_descriptors(&self, a: RawPid, b: RawPid) -> Result<bool, Errno> {
        let row = self.share_descriptors.iter().rev().find(|(x, y, _)| (*x, *y) == (a, b));
        match row {
            Some((_, _, answer)) => *answer,
            None => self
                .real(&format!("share_descriptors of {a} and {b}"))
                .share_descriptors(a, b),
        }
    }

    fn signal_probe(&self, target: Pid) -> Result<(), Errno> {
        self.signal_probe_calls.fetch_add(1, Ordering::Relaxed);
        let reads = self.read_counts.lock().expect("no panic holds the counts").clone();
        let rows = || self.signal_probes.iter().rev().filter(|(p, _, _)| *p == target);
        let row = rows()
            .find(|(_, wait, _)| wait.is_over(&reads, 0))
            .or_else(|| rows().find(|(_, wait, _)| matches!(wait, OpenWait::None)));
        match row {
            Some((_, _, answer)) => *answer,
            None => self.real(&format!("signal_probe of {target:?}")).signal_probe(target),
        }
    }

    fn process_group(&self, target: Pid) -> Result<libc::pid_t, Errno> {
        let earlier = {
            let mut asks = self.process_group_asks.lock().expect("no panic holds the asks");
            asks.push(target);
            asks.iter().filter(|asked| **asked == target).count() - 1
        };
        let row = self
            .process_groups
            .iter()
            .filter(|(p, from, _)| *p == target && *from <= earlier)
            .max_by_key(|(_, from, _)| *from);
        match row {
            Some((_, _, answer)) => *answer,
            None => self.real(&format!("process_group of {target:?}")).process_group(target),
        }
    }

    fn peek(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno> {
        match take_wait_row(&self.peeks, pidfd) {
            Some(answer) => answer,
            None => self.real("a peek").peek(pidfd),
        }
    }

    fn consume(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno> {
        match take_wait_row(&self.consumes, pidfd) {
            Some(answer) => answer,
            None => self.real("a consume").consume(pidfd),
        }
    }

    fn pidfd_info(&self, pidfd: BorrowedFd<'_>) -> Support {
        ask_capability(&self.pidfd_info, || self.real("pidfd_info").pidfd_info(pidfd))
    }

    fn send_with_group_flag(&self, flagged: &mut dyn FnMut() -> GroupSent) -> Option<GroupSent> {
        let first = self
            .first_pidfd_group_signal
            .lock()
            .expect("no panic holds the capability")
            .take();
        let stated = first.or(*self.pidfd_group_signal.lock().expect("no panic holds the capability"));
        match stated {
            Some(present) => present.then(flagged),
            None => self.real("send_with_group_flag").send_with_group_flag(flagged),
        }
    }
}
