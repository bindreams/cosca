//! Async `Child` handle: the sync [`Child`](crate::Child) with awaited waits.

#[path = "child/graceful.rs"]
mod graceful;

#[path = "child/suspended.rs"]
mod suspended;
pub use suspended::SuspendedChild;

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::process::ExitStatus;

use crate::containment::dispatch::Swept;
use crate::containment::Containment;
use crate::error::Error;
use crate::identity::ProcessId;
use crate::pipe::ParentEnd;
use crate::stdio::Fd;
use crate::tokio::wait::{require_drivers, require_drivers_within, WaitKind};

/// Parent ends of the child's pipes (0/1/2 and fd >= 3), keyed by descriptor: the raw sync
/// `ParentEnd`, converted to a reactor pipe at take time.
pub(super) type FdPipes = BTreeMap<Fd, ParentEnd>;

/// Take the read end on `fd` out of `ends` (the first call moves it out, later calls find none) as a
/// reactor pipe. A write end is put back. If the reactor refuses the end it closes, and the error is
/// returned.
fn try_take_reader(ends: &mut FdPipes, fd: Fd) -> std::io::Result<Option<super::stdio::OwnedRead>> {
    match ends.remove(&fd) {
        None => Ok(None),
        Some(ParentEnd::Reader(r)) => super::stdio::register_reader(r).map(Some),
        Some(end) => {
            ends.insert(fd, end);
            Ok(None)
        }
    }
}

/// [`try_take_reader`] for a write end.
fn try_take_writer(ends: &mut FdPipes, fd: Fd) -> std::io::Result<Option<super::stdio::OwnedWrite>> {
    match ends.remove(&fd) {
        None => Ok(None),
        Some(ParentEnd::Writer(w)) => super::stdio::register_writer(w).map(Some),
        Some(end) => {
            ends.insert(fd, end);
            Ok(None)
        }
    }
}

/// The public taker over a fallible one: a refusal is logged at warn, naming `fd` and `what` end,
/// and `consequence` for the child, and the end, which was closed, is `None`.
fn logged<T>(taken: std::io::Result<Option<T>>, fd: Fd, what: &str, consequence: &str) -> Option<T> {
    taken.unwrap_or_else(|e| {
        log::warn!(
            "{fd} {what} dropped: tokio conversion failed ({report}); {consequence}",
            report = crate::error::Report(&e)
        );
        None
    })
}

/// The child's process handle, as the sync [`Child`](crate::Child) lends it. A wait on the handle
/// blocks the thread; [`wait`](Child::wait) awaits the exit.
#[cfg(windows)]
impl std::os::windows::io::AsHandle for Child {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.inner.as_handle()
    }
}

const BROKEN_PIPE: &str = "the child will see a broken pipe on writes";
const EOF_ON_READS: &str = "the child will see EOF on reads";

/// A spawned child process the crate owns, with async waits: the sync [`Child`](crate::Child)'s
/// policy, written once, over the same process handle. Its waits register the process with the
/// runtime; its signals, its tree operations and its drop are the sync `Child`'s.
///
/// What the drop does, and what it waits for, is stated on
/// [`Command::kill_on_drop`](crate::Command::kill_on_drop): the drop blocks the dropping thread only
/// when it waits. To wait without blocking, call [`kill`](Child::kill) or
/// [`kill_tree`](Child::kill_tree), then await [`wait`](Child::wait) (and
/// [`wait_tree`](Child::wait_tree) for a tree), before dropping.
#[derive(Debug)]
pub struct Child {
    pub(crate) inner: crate::Child,
}

impl Child {
    /// The async handle over `inner`, which a spawn made with the async policy.
    pub(super) fn from_sync(inner: crate::Child) -> Child {
        Child { inner }
    }

    /// What a call that ends this child's tree waits for: its drain where it has an edge, and the exits of its
    /// members where it has none.
    fn tree_wait_kind(&self) -> WaitKind {
        match self.inner.tree.drain_edge() {
            Some(_) => WaitKind::Drain,
            None => WaitKind::Exit,
        }
    }

    /// The failed run's teardown, awaited: what became of the child, and the child itself if its
    /// teardown could not end it (a refused kill, a running elevation front), and what failed in it.
    pub(super) async fn tear_down_awaiting(self) -> crate::child::drop_teardown::Torn {
        self.inner
            .tear_down_or_hand_back_awaiting(crate::child::owned::teardown::Disposition::HandBack)
            .await
    }

    /// The child's stable identity; see [`Child::id`](crate::Child::id).
    pub fn id(&self) -> Option<ProcessId> {
        self.inner.id()
    }

    /// The pid the child had at spawn. A number only: it does not say the process still holds it
    /// (an identity is [`id`](Self::id)).
    pub fn pid(&self) -> u32 {
        self.inner.pid()
    }

    /// Whether the child is still running, read through the child's own handle, with or without an
    /// [`id`](Self::id); see [`Child::is_alive`](crate::Child::is_alive).
    pub fn is_alive(&self) -> crate::identity::Liveness {
        self.inner.is_alive()
    }

    /// The tree-teardown mechanism for this child; see [`Child::containment`](crate::Child::containment).
    pub fn containment(&self) -> Containment {
        self.inner.containment()
    }

    /// The achieved elevation state, or `None` if elevation was not requested (mirrors the sync
    /// [`Child::elevation`](crate::Child::elevation)).
    pub fn elevation(&self) -> Option<crate::elevation::ElevationReport> {
        self.inner.elevation()
    }

    /// Take the child's stdin, once; `None` if it is not piped, already taken, or registering the
    /// end with the reactor failed (logged at warn).
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled: the end registers with the reactor
    /// when taken, in the runtime current then, not in the one that spawned the child.
    pub fn stdin(&mut self) -> Option<super::stdio::ChildStdin> {
        logged(self.stdin_or_error(), Fd::STDIN, "write end", EOF_ON_READS)
    }

    /// [`stdin`](Self::stdin) that returns the reactor's refusal as an error, not `None`. The end is
    /// closed then.
    fn stdin_or_error(&mut self) -> std::io::Result<Option<super::stdio::ChildStdin>> {
        Ok(try_take_writer(&mut self.inner.pipes, Fd::STDIN)?.map(|inner| super::stdio::ChildStdin { inner }))
    }

    /// Take the child's stdout, once; `None` if it is not piped, already taken, or registering the
    /// end with the reactor failed (logged at warn).
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled: the end registers with the reactor
    /// when taken, in the runtime current then, not in the one that spawned the child.
    pub fn stdout(&mut self) -> Option<super::stdio::ChildStdout> {
        logged(self.stdout_or_error(), Fd::STDOUT, "read end", BROKEN_PIPE)
    }

    /// [`stdout`](Self::stdout) that returns the reactor's refusal as an error, not `None`. The end
    /// is closed then.
    fn stdout_or_error(&mut self) -> std::io::Result<Option<super::stdio::ChildStdout>> {
        Ok(try_take_reader(&mut self.inner.pipes, Fd::STDOUT)?.map(|inner| super::stdio::ChildStdout { inner }))
    }

    /// Take the child's stderr, once; `None` if it is not piped, already taken, or registering the
    /// end with the reactor failed (logged at warn).
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled: the end registers with the reactor
    /// when taken, in the runtime current then, not in the one that spawned the child.
    pub fn stderr(&mut self) -> Option<super::stdio::ChildStderr> {
        logged(self.stderr_or_error(), Fd::STDERR, "read end", BROKEN_PIPE)
    }

    /// [`stderr`](Self::stderr) that returns the reactor's refusal as an error, not `None`. The end
    /// is closed then.
    fn stderr_or_error(&mut self) -> std::io::Result<Option<super::stdio::ChildStderr>> {
        Ok(try_take_reader(&mut self.inner.pipes, Fd::STDERR)?.map(|inner| super::stdio::ChildStderr { inner }))
    }

    /// Take the parent's read end of the pipe on child descriptor `fd` (configured via
    /// `Command::fd(n, Stdio::pipe_out())`), as a reactor-registered pipe. Unix only.
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled (the pipe registers with the
    /// reactor).
    ///
    /// # Returns
    ///
    /// `Some(receiver)` on success. `None` if the fd was not configured as a piped read end,
    /// if it was already taken, or if converting the end to a reactor pipe failed (fstat/fcntl
    /// or reactor registration; logged at warn; the dropped end closes the fd, so the child
    /// observes EPIPE on its write end — a visible failure, never a hang).
    #[cfg(unix)]
    pub fn fd_read_end(&mut self, fd: impl Into<crate::stdio::Fd>) -> Option<::tokio::net::unix::pipe::Receiver> {
        let fd = fd.into();
        logged(try_take_reader(&mut self.inner.pipes, fd), fd, "read end", BROKEN_PIPE)
    }

    /// Take the parent's write end of the pipe on child descriptor `fd` (configured via
    /// `Command::fd(n, Stdio::pipe_in())`). Unix only.
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled (the pipe registers with the
    /// reactor).
    ///
    /// # Returns
    ///
    /// `Some(sender)` on success. `None` if the fd was not configured as a piped write end,
    /// if it was already taken, or if converting the end to a reactor pipe failed (fstat/fcntl
    /// or reactor registration; logged at warn; the dropped end closes the fd, so the child
    /// observes EOF on its read end — a visible failure, never a hang).
    #[cfg(unix)]
    pub fn fd_write_end(&mut self, fd: impl Into<crate::stdio::Fd>) -> Option<::tokio::net::unix::pipe::Sender> {
        let fd = fd.into();
        logged(
            try_take_writer(&mut self.inner.pipes, fd),
            fd,
            "write end",
            EOF_ON_READS,
        )
    }

    /// Take the parent's read end of the pipe on child descriptor `fd` (configured via
    /// `Command::fd(n, Stdio::pipe_out())`), as an async [`ChildStdout`](super::stdio::ChildStdout).
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled (the pipe registers with the
    /// reactor).
    ///
    /// # Returns
    ///
    /// `Some(reader)` on success. `None` if the fd was not configured as a piped read end, if it
    /// was already taken, or if registering the end with the reactor failed (logged at warn; the
    /// dropped end closes the pipe, so the child observes a broken pipe on its write end — a
    /// visible failure, never a hang). A wrong-direction take (a write end) leaves the end in place
    /// for [`fd_write_end`](Child::fd_write_end).
    #[cfg(windows)]
    pub fn fd_read_end(&mut self, fd: impl Into<Fd>) -> Option<super::stdio::ChildStdout> {
        let fd = fd.into();
        logged(try_take_reader(&mut self.inner.pipes, fd), fd, "read end", BROKEN_PIPE)
            .map(|inner| super::stdio::ChildStdout { inner })
    }

    /// Take the parent's write end of the pipe on child descriptor `fd` (configured via
    /// `Command::fd(n, Stdio::pipe_in())`), as an async [`ChildStdin`](super::stdio::ChildStdin).
    ///
    /// # Panics
    ///
    /// Panics outside a runtime with the IO driver enabled (the pipe registers with the
    /// reactor).
    ///
    /// # Returns
    ///
    /// `Some(writer)` on success. `None` if the fd was not configured as a piped write end, if it
    /// was already taken, or if registering the end with the reactor failed (logged at warn; the
    /// dropped end closes the pipe, so the child observes EOF on its read end). A wrong-direction
    /// take leaves the end in place for [`fd_read_end`](Child::fd_read_end).
    #[cfg(windows)]
    pub fn fd_write_end(&mut self, fd: impl Into<Fd>) -> Option<super::stdio::ChildStdin> {
        let fd = fd.into();
        logged(
            try_take_writer(&mut self.inner.pipes, fd),
            fd,
            "write end",
            EOF_ON_READS,
        )
        .map(|inner| super::stdio::ChildStdin { inner })
    }

    /// Test-only: whether this child is inside the crate's Job Object (`IsProcessInJob`
    /// against the held handle, not "any job"). `pub` so integration tests can call it.
    #[cfg(windows)]
    pub fn test_job_handle_contains_self(&self) -> bool {
        self.inner.test_job_handle_contains_self()
    }

    /// Test-only: [`test_job_handle_contains_self`](Self::test_job_handle_contains_self) for any
    /// `pid`, e.g. a descendant. `false` if the child is not job-contained or `pid` cannot be
    /// opened.
    #[cfg(windows)]
    pub fn test_job_handle_contains(&self, pid: u32) -> bool {
        self.inner.test_job_handle_contains(pid)
    }

    /// Block until the child exits, returning its status. For a bounded wait, fix a deadline
    /// instant once (`let deadline = tokio::time::Instant::now() + d;`) and use
    /// `tokio::time::timeout_at(deadline, child.wait())`, not a duration re-derived later.
    ///
    /// Closes the stdin pipe first if it was not taken, so a child that reads stdin to EOF can
    /// exit. That includes a stdin that is a merge target.
    ///
    /// # Runtime
    ///
    /// On Unix it needs a runtime with the IO **and** time drivers enabled (the `#[tokio::main]` /
    /// `#[tokio::test]` defaults), on every call: missing either, tokio panics before stdin is closed, also
    /// when the child has already exited. On Windows the wait holds no thread and needs neither,
    /// nor a runtime.
    pub async fn wait(&mut self) -> Result<ExitStatus, Error> {
        require_drivers(WaitKind::Exit);
        drop(self.inner.pipes.remove(&Fd::STDIN));
        self.inner.wait_async().await
    }

    /// [`wait`](Child::wait), which calls `warn` once, with `after`, if the child has not exited `after` into
    /// the wait, and goes on waiting. An error from the look ends the wait and is returned.
    ///
    /// `Ok(None)` is `deadline` (real clock) passed with the child running. Unlike `wait`, a call with a
    /// deadline closes an untaken stdin only once the child has exited, so a child that exits only at its
    /// stdin's end runs to the deadline. No warn is made for a deadline before the threshold.
    #[cfg(windows)]
    pub(crate) async fn wait_saying(
        &mut self,
        after: std::time::Duration,
        warn: impl FnOnce(std::time::Duration),
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<ExitStatus>, Error> {
        let proc = self.inner.proc.os_process();
        // An overflowing threshold is never due.
        if let Some(due) =
            crate::wait::deadline_from(after).filter(|due| deadline.is_none_or(|deadline| *due < deadline))
        {
            if !crate::tokio::drive::exited_until(proc, Some(due)).await? {
                warn(after);
            }
        }
        if deadline.is_some() && !crate::tokio::drive::exited_until(proc, deadline).await? {
            return Ok(None);
        }
        self.wait().await.map(Some)
    }

    /// The root's reap, as [`crate::Child::reap_outcome`] answers it, awaited: closes an untaken stdin first.
    pub(crate) async fn reap_outcome(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> Result<crate::child::owned::ChildWaitOutcome, Error> {
        drop(self.inner.pipes.remove(&Fd::STDIN));
        self.inner.reap_outcome_async(deadline).await
    }

    /// Exit status if the child has already exited (non-blocking).
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, Error> {
        self.inner.try_wait()
    }

    /// Hard-kill the (lone) child. On Linux the signal goes through the pidfd the spawn holds, and
    /// on Windows through the process handle, so neither can race a recycled pid; a refused
    /// `pidfd_open` cannot fail it. On macOS it goes through the child's audit token, which the
    /// kernel checks against the process the pid names, so it cannot reach a recycled pid either.
    /// `Ok(())` if the child already exited, was reaped by a prior `wait`, or was reaped by someone
    /// else.
    /// Signal-only: does not reap — `wait().await` (or `Drop`) collects the exit status.
    ///
    /// **An elevated child behind a front** gets no signal of its own while it runs: in a Linux
    /// cgroup that holds it this kills, through `cgroup.kill`, what is still in the cgroup, and
    /// otherwise it sends nothing. An elevated program that moves its front out of the cgroup and
    /// back again around the kill can make an `Ok` false; `wait` stays truthful. See the sync
    /// [`Child::kill`](crate::Child::kill).
    pub fn kill(&mut self) -> Result<(), Error> {
        self.inner.kill()
    }

    /// Hard-kill the contained tree. Requires an actionable containment mechanism
    /// (errors `Unsupported` otherwise — use [`kill`](Child::kill) for a lone process).
    ///
    /// As the sync [`Child::kill_tree`](crate::Child::kill_tree): same `Ok`, errors and stated limits.
    /// The kill is sent on the calling thread, which it blocks while another call is sending to this tree;
    /// the wait for the members, the root and the drain edge is awaited.
    /// [`send_kill_tree`](Self::send_kill_tree) is the call that only sends.
    ///
    /// Dropping the future after the kill was sent leaves the members killed and stops only the
    /// wait; what the handle's drop then waits for is stated on
    /// [`Command::kill_on_drop`](crate::Command::kill_on_drop).
    ///
    /// # Runtime
    ///
    /// As [`wait`](Self::wait): on Unix it needs a runtime with the IO **and** time drivers enabled, and on
    /// Windows neither, but a runtime if the child is in a Job Object, whose members are looked for on the
    /// blocking pool. A missing driver panics before anything is sent. A call that answers `Unsupported`
    /// needs none, nor does [`send_kill_tree`](Self::send_kill_tree).
    pub async fn kill_tree(&self) -> Result<(), Error> {
        self.inner.require_contained()?;
        require_drivers(self.tree_wait_kind());
        self.kill_tree_after("kill_tree", None).wait_async(None).await
    }

    /// As the sync [`Child::kill_tree_timeout`](crate::Child::kill_tree_timeout), awaited; `timeout` is counted on
    /// tokio's clock. The kill is sent as [`kill_tree`](Self::kill_tree) sends it.
    ///
    /// # Runtime
    ///
    /// As [`kill_tree`](Self::kill_tree). At a zero `timeout` every wait is one look, so it needs no driver; on
    /// Windows a child in a Job Object still needs a runtime.
    pub async fn kill_tree_timeout(&self, timeout: std::time::Duration) -> Result<(), Error> {
        self.inner.require_contained()?;
        require_drivers_within(self.tree_wait_kind(), timeout);
        // Taken before the sweep, which the timeout covers too.
        let deadline = crate::stop::Deadline::tokio(timeout);
        self.kill_tree_after("kill_tree_timeout", None)
            .wait_async(deadline)
            .await
    }

    /// [`kill_tree`](Self::kill_tree) that sends and does not wait, as the sync
    /// [`Child::send_kill_tree`](crate::Child::send_kill_tree) does: `Ok` says every member was
    /// reached, not that any has exited. It waits for no exit. It sends on the calling thread, which it
    /// first blocks while another call is sending to this tree. [`wait_tree`](Self::wait_tree) waits
    /// where the mechanism has a drain edge.
    pub fn send_kill_tree(&self) -> Result<(), Error> {
        self.inner.require_contained()?;
        self.inner.send_kill_tree_after("send_kill_tree", None)
    }

    /// [`kill_tree`](Self::kill_tree) for the operation `op`, as a step of it that already sent
    /// `earlier`, so an error never claims the whole operation sent nothing. `op` names the call in
    /// what it reports. The [`Swept`] has the answer and the wait for what the kill reached, which the
    /// caller awaits ([`wait_async`](Swept::wait_async)). The caller has checked that the tree is contained.
    pub(crate) fn kill_tree_after(&self, op: &'static str, earlier: Option<&str>) -> Swept<'_> {
        self.inner
            .kill_tree_after(op, earlier, None, crate::child::RootSeen::MayRun)
    }

    /// Send the graceful termination signal to the contained group — `SIGTERM` via
    /// `killpg`/cgroup, or `CTRL_BREAK` to the job/console group. **Signal-only:** does
    /// not wait for the members to exit, and does not reap; on a Linux cgroup tree it awaits the tree's
    /// freeze, with no bound, before it sends (the sync call says what holds that wait and what the freeze
    /// cannot do); a call dropped during that wait sends nothing. Requires an actionable containment mechanism (errors
    /// `Unsupported` otherwise). Cooperative best-effort: on the `TreeWalk` mechanism,
    /// [`Containment::TreeWalk`](crate::Containment::TreeWalk) says what the signal reaches, and what
    /// the call answers for a process the walk cannot read.
    ///
    /// The sync [`Child::terminate_tree`](crate::Child::terminate_tree), with every case it documents: it
    /// awaits the child's stop action
    /// ([`Command::graceful_stop`](crate::tokio::Command::graceful_stop), else
    /// [`stop::default`](crate::tokio::stop::default)) on a target that stands for the tree, and answers what
    /// the action answers, with how its last prepared send went when it failed: the error is a
    /// [`StopError`](crate::stop::StopError), as for the sync call.
    ///
    /// On Unix, the stop of a `TreeWalk` tree is sent on the calling thread, which it blocks while another
    /// call is sending to this tree.
    ///
    /// See [`terminate_tree_timeout`](Child::terminate_tree_timeout) to bound the waits.
    ///
    /// # Runtime
    ///
    /// As [`terminate`](Child::terminate): the default action on Unix needs no driver (on a cgroup tree it
    /// awaits the tree's freeze, which needs none without a timeout), and on Windows needs a runtime if it goes
    /// through the console-event proxy; an
    /// action that awaits [`tokio::stop::wait_exit`](crate::tokio::stop::wait_exit) with a non-zero grace
    /// needs, on Unix, a runtime with the IO **and** time drivers enabled. A call that answers `Unsupported`
    /// needs none.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn terminate_tree(&self) -> Result<(), crate::stop::StopError> {
        crate::child::graceful::shutdown::terminate_tree(self, None).await
    }

    /// [`terminate_tree`](Child::terminate_tree), with a bound on the waits cosca makes for the stop action: they
    /// end by `timeout` from the call's start. What [`terminate_timeout`](Child::terminate_timeout) says of the
    /// bound (which waits it covers, and that the proxy's start is not covered), of `wait_exit` and of the
    /// answers holds here, and so does what the sync
    /// [`terminate_tree_timeout`](crate::Child::terminate_tree_timeout) says of a cgroup tree that has not frozen and
    /// of a `TreeWalk` tree that another call is sending to. The wait for that other call blocks the thread.
    ///
    /// # Runtime
    ///
    /// As [`terminate_tree`](Child::terminate_tree), and as [`terminate_timeout`](Child::terminate_timeout) at a
    /// zero `timeout`. On a Linux cgroup tree a non-zero `timeout` with the default action needs the time
    /// driver, for the wait for the tree's freeze, also when it has run out by the send, as
    /// `tokio::stop::send_signal` says.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn terminate_tree_timeout(&self, timeout: std::time::Duration) -> Result<(), crate::stop::StopError> {
        crate::child::graceful::shutdown::terminate_tree(self, crate::stop::Deadline::tokio(timeout)).await
    }

    /// Block until the contained tree's drain is observed: a cgroup leaf with no process left, a
    /// Windows job with no member left, a macOS marker with no holder left. A status is never
    /// collected by this call, only the root's own `wait`/`try_wait` does that. On Windows an empty
    /// process list is not the drain, within the limit stated at
    /// [`Child::wait_tree`](crate::Child::wait_tree). Once the drain is seen it awaits the root's exit
    /// report, or answers for a macOS root that dropped its marker, as
    /// [`Child::wait_tree`](crate::Child::wait_tree) says. Requires a mechanism with a real
    /// kernel drain edge (`Unsupported` otherwise — cgroup v2, a Windows job object, and the macOS fd
    /// marker have one; `ProcessGroup`/`Session`/`TreeWalk` and an uncontained or
    /// nested-`Delegated` child do not). No polling interval: macOS waits on the reactor; Linux
    /// awaits a broadcast from a thread the leaf owns, started by the first wait that blocks and
    /// joined when the child is dropped; Windows awaits waits on the job's members (job objects have no
    /// pollable handle), which a dropped future releases. No wait occupies the blocking pool.
    ///
    /// # Runtime
    ///
    /// As [`wait`](Self::wait): on Unix it needs a runtime with the IO **and** time drivers enabled, also
    /// when the tree has already drained. On Windows it needs neither, but it needs a runtime, whose blocking
    /// pool looks for the Job's members, and panics outside one. A call that answers `Unsupported` needs none.
    pub async fn wait_tree(&self) -> Result<crate::containment::TreeDrain, Error> {
        let edge = self.inner.tree.require_drain_edge()?;
        require_drivers(WaitKind::Drain);
        match self.inner.after_drain(edge.wait_async(None).await?)? {
            ControlFlow::Break(answer) => Ok(answer),
            ControlFlow::Continue(drain) => {
                super::drive::exited_until(self.inner.proc.os_process(), None).await?;
                Ok(drain)
            }
        }
    }

    /// Like [`wait_tree`](Child::wait_tree) but bounded by `timeout`.
    /// `TreeDrain::MembersRemain` at expiry is not an error. A `timeout` so large it would
    /// overflow `Instant` is treated as unbounded, matching [`wait_tree`](Child::wait_tree).
    /// `MembersRemain` means the tree was not seen drained, or the root's exit not reported, by the
    /// deadline; on Windows the wait answers from the job's list as of its last look, in which a
    /// member that has just exited can still appear. The limits stated at
    /// [`Child::wait_tree`](crate::Child::wait_tree) hold.
    ///
    /// # Runtime
    ///
    /// As [`wait_tree`](Child::wait_tree). A zero `timeout` is one look and needs no driver; on
    /// Windows it still needs a runtime.
    pub async fn wait_tree_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<crate::containment::TreeDrain, Error> {
        use crate::stop::ClockKind;

        let edge = self.inner.tree.require_drain_edge()?;
        require_drivers_within(WaitKind::Drain, timeout);
        let deadline = crate::stop::Deadline::tokio(timeout);
        let drain = edge
            .wait_async(deadline.and_then(|d| d.at_on(ClockKind::Tokio)))
            .await?;
        let drain = match self.inner.after_drain(drain)? {
            ControlFlow::Break(answer) => return Ok(answer),
            ControlFlow::Continue(drain) => drain,
        };
        let by = deadline.and_then(|d| d.at_on(ClockKind::ASYNC_PROCESS_WAIT));
        if super::drive::exited_until(self.inner.proc.os_process(), by).await? {
            return Ok(drain);
        }
        Ok(crate::containment::TreeDrain::MembersRemain)
    }

    /// Leave the child (and its contained tree) running after this handle drops (opt out of
    /// kill-on-drop). Also disarms the containment resource, so its own `Drop` never kills the
    /// tree itself, though after a kill on this handle its `Drop` can still wait for that kill's
    /// drain before giving up the leaf. After a send, await [`wait_tree`](Self::wait_tree) first.
    /// When the drop waits, and what it leaves behind, is stated on
    /// [`Command::kill_on_drop`](crate::Command::kill_on_drop).
    ///
    /// `Ok` promises that cosca no longer kills the tree: not this handle's drop, and not the
    /// containment resource's close. It makes no promise about a job the caller's own process runs
    /// in (see `breakaway_from_job()`).
    ///
    /// # Errors
    ///
    /// On Windows, the refusal of the OS to clear `KILL_ON_JOB_CLOSE` on the child's Job Object
    /// ([`Error::Io`], with the Win32 code). The handle is then unchanged and still armed: its
    /// drop kills the tree. Retry `detach`, keep the handle, or kill the tree on purpose. No other
    /// platform's disarm can fail. A child that `kill_on_drop(false)` already disarmed is `Ok`
    /// without asking the OS.
    pub fn detach(&mut self) -> Result<(), Error> {
        self.inner.disarm()
    }
}

/// The async policy of a spawn: what the sync spawn is told so that a teardown of the child it makes
/// warns past [`slow_teardown_after`], and an [`Unreaped`](crate::Unreaped) it hands back lets the
/// child go when dropped. Built per spawn: the threshold is read when the spawn starts.
pub(crate) fn async_policy() -> crate::child::spawn::policy::SpawnPolicy {
    crate::child::spawn::policy::SpawnPolicy {
        teardown_warn_after: slow_teardown_after(),
        unreaped_drop: crate::child::owned::unreaped::DropKind::LetGo,
    }
}

/// How long a failed spawn's teardown, or the armed drop, waits for what it killed before it warns
/// that it is still waiting: [`LATE`](crate::wait::teardown_warn::LATE). In a test, only one that opted in
/// (`fault::warn_slow_teardowns_after`): a loaded runner could pass the threshold, and a test's verdict
/// must not depend on elapsed time.
pub(crate) fn slow_teardown_after() -> Option<std::time::Duration> {
    #[cfg(test)]
    return fault::slow_teardown_after();
    #[cfg(not(test))]
    Some(crate::wait::teardown_warn::LATE)
}

#[cfg(test)]
#[path = "child_tests.rs"]
mod child_tests;

#[cfg(all(test, windows))]
#[path = "child/disarm_refused_tests.rs"]
mod disarm_refused_tests;

#[cfg(test)]
#[path = "child_pipe_conversion_tests.rs"]
mod child_pipe_conversion_tests;

#[cfg(test)]
#[path = "child_wait_tree_tests.rs"]
mod child_wait_tree_tests;

#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    thread_local! {
        static SLOW_TEARDOWN_AFTER: Cell<Option<std::time::Duration>> = const { Cell::new(None) };
    }

    /// A failed spawn's teardown, or an armed drop, on THIS thread warns once its wait passes
    /// `after` (see [`slow_teardown_after`](super::slow_teardown_after)). At zero the threshold is
    /// passed at the teardown's first look, with no elapsed time involved; a nonzero `after` is
    /// stated under a frozen clock.
    pub(crate) fn warn_slow_teardowns_after(after: std::time::Duration) -> WarnSlowTeardowns {
        SLOW_TEARDOWN_AFTER.with(|w| w.set(Some(after)));
        WarnSlowTeardowns(())
    }

    #[must_use = "the warn is off again as soon as the guard is dropped"]
    pub(crate) struct WarnSlowTeardowns(());

    impl Drop for WarnSlowTeardowns {
        fn drop(&mut self) {
            SLOW_TEARDOWN_AFTER.with(|w| w.set(None));
        }
    }

    pub(super) fn slow_teardown_after() -> Option<std::time::Duration> {
        SLOW_TEARDOWN_AFTER.with(Cell::get)
    }
}
