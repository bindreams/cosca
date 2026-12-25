//! Crate error taxonomy.

use std::sync::Arc;

/// Why splitting a command line failed. `pos` is a 0-based byte offset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind} at offset {pos}")]
pub struct QuoteError {
    pub pos: usize,
    pub kind: QuoteErrorKind,
}

impl QuoteError {
    pub(crate) fn new(pos: usize, kind: QuoteErrorKind) -> Self {
        QuoteError { pos, kind }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum QuoteErrorKind {
    #[error("unterminated single quote")]
    UnterminatedSingleQuote,
    #[error("unterminated double quote")]
    UnterminatedDoubleQuote,
    #[error("trailing backslash")]
    TrailingBackslash,
    /// The text is not valid UTF-8, and the target grammar (AppleScript) is
    /// defined over UTF-8 text rather than bytes.
    #[error("not valid UTF-8")]
    NonUtf8,
    /// A character the target grammar cannot express at all.
    #[error("character cannot be represented in this grammar")]
    UnrepresentableChar,
}

/// Runtime elevation failures — "could work here but failed now" (contrast
/// [`Error::Unsupported`], which is "can never work on this platform").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ElevationErrorKind {
    /// The requested (or auto-detected) backend is not on PATH, or the resolved
    /// backend could not be executed (source: the exec's error), or the search for it could not be
    /// completed (source: the lookup's error). An exec the host had no memory, process or descriptor
    /// for is an [`Error::Io`], and one too long for it is [`CommandTooLong`](Self::CommandTooLong).
    /// See also [`Backend::Auto`](crate::elevation::Backend::Auto), which can
    /// leave a request open for every caller.
    #[error("no usable elevation backend is available")]
    BackendUnavailable,
    /// POSIX: the [`Auth::Stdin`](crate::elevation::Auth::Stdin) password could not be written to
    /// `sudo -S` in full.
    ///
    /// A tool that refuses the credentials (a wrong password, `sudo -n` with no cached credential,
    /// no terminal to prompt on) is not this: the tool reports it, on its stderr and in its exit
    /// status.
    #[error("the elevation password could not be delivered")]
    PasswordNotDelivered,
    /// Windows: the `runas` launch could not be made. One of:
    ///
    /// - COM could not be initialised, before the launch;
    /// - `ShellExecuteEx(runas)` failed. Where the launch may have happened, a spawn returns this
    ///   inside [`Error::MayHaveStarted`].
    ///
    /// A launch that succeeded and returned no process handle is [`Untracked`](Self::Untracked).
    #[error("the elevation launch failed")]
    LaunchFailed,
    /// The UAC / GUI prompt was cancelled by the user (Windows `ERROR_CANCELLED`).
    #[error("elevation prompt was declined")]
    AuthDeclined,
    /// An unprivileged parent could not signal or stop its elevated child: the OS refused the
    /// signal (EPERM on POSIX, ACCESS_DENIED on Windows), or the tracked process is a front (see
    /// [`Child::kill`](crate::Child::kill)), so nothing was sent. `detail` says which, and whether
    /// the child is still running.
    #[error("could not signal or stop an elevated child")]
    Unkillable,
    /// The elevation launch succeeded, but cosca has no [`Child`](crate::Child) to return for it.
    /// Windows, one of:
    ///
    /// - the child launched and the parent holds its handle, but could not read its process id
    ///   (`GetProcessId`), which a [`Child`](crate::Child) needs. Whether it was terminated is
    ///   reported in the error `detail`;
    /// - `ShellExecuteEx(runas)` succeeded and returned no process handle. The program may be
    ///   running, and nothing can end it.
    ///
    /// A spawn returns it inside [`Error::MayHaveStarted`]. A child whose identity cannot be read
    /// is not this: it is returned with no [`id`](crate::Child::id).
    ///
    /// For the first case the spawn terminates the child and waits for it. A UAC handle may be
    /// granted no right to terminate: the refused kill hands the child back in the error's
    /// `unreaped` ([`Unreaped`](crate::Unreaped)), and dropping the error from a sync spawn then
    /// blocks until the elevated program exits (a tokio spawn's lets it go).
    /// [`wait`](crate::Unreaped::wait) or [`leak`](crate::Unreaped::leak) settles it first.
    #[error("the elevation launch could not be tracked")]
    Untracked,
    /// Linux and macOS: the elevation command's arguments and environment exceeded this host's exec
    /// budget: the backend's exec failed with `E2BIG` (the source), or, on macOS, the composed
    /// AppleScript alone is over `kern.argmax` (no source). A property of THIS command on THIS host,
    /// not of the platform: a shorter command, or a host with a larger budget, succeeds.
    #[error("the elevation command is too long for this host")]
    CommandTooLong,
}

/// Why the current [`Session`](crate::identity::Session) could not be read, or why a stored session
/// ([`Session::check`](crate::identity::Session::check)) or id
/// ([`UncheckedProcessId::check`](crate::identity::UncheckedProcessId::check)) is refused.
///
/// No variant says whether the process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionErrorKind {
    /// The stored session, or an older record read as one, has a format version this build does not read.
    #[error("unknown format version")]
    UnknownVersion,
    /// The ids were stored on another OS, whose keys are other numbers.
    #[error("stored on another platform")]
    ForeignPlatform,
    /// The stored session has this version and platform but lacks its boot, has a blank one or two of them, or on
    /// Linux lacks its pid namespace. cosca writes one boot and that namespace, so the file was damaged, edited,
    /// merged with an older one or written by another program.
    #[error("the stored session is incomplete")]
    Incomplete,
    /// The ids were stored in another boot. A key of that boot can be another process's in this one. A file shared
    /// with another machine, a virtual one included, can name processes that still run there.
    #[error("stored in another boot")]
    ForeignBootSession,
    /// Linux: the boot ids differ, but at least one is not the kernel's own: a container runtime (systemd-nspawn,
    /// LXC) mounted a file over it. The ids are of an earlier start of this container, or of this same boot, stored
    /// on the host, in another container or under another mount of `/proc`; cosca cannot tell which. Forget them only
    /// if your program knows that nothing outside this container, or under another `/proc` in it, uses its file.
    #[error("stored under a boot id that cannot be compared with the current one")]
    IncomparableBootSession,
    /// Linux: the ids were stored in another pid namespace, where a pid names another process.
    #[error("stored in another pid namespace")]
    ForeignPidNamespace,
    /// Linux before 6.9: the ids were stored in another time namespace, where the same process has another start
    /// time, or only one of the two sessions names one. Only from
    /// [`UncheckedProcessId::check`](crate::identity::UncheckedProcessId::check).
    #[error("stored in another time namespace")]
    ForeignTimeNamespace,
    /// This host's own session could not be read, which says nothing of the stored one. The file or call that
    /// failed is in the error's `detail`, and its cause is the `source`.
    #[error("the current session is unreadable")]
    Unreadable,
}

/// A non-empty, ordered list of the errors that one operation's failure is made of, built only by
/// cosca. [`Error::Several`] holds one as the `source` of the variant the failing site returns,
/// [`Error::MembersLeft`] holds the members a tree kill left, and [`Error::MayHaveStarted`] the
/// failures of its teardown. [`iter`](Failures::iter) gives the count (`iter().len()`).
#[derive(Debug, Clone)]
pub struct Failures {
    // Never empty. A boxed slice, not a `Vec`: an error that holds a list
    // in each of its variants stays small enough for a `Result` of it.
    members: Box<[Arc<Error>]>,
}

impl Failures {
    /// The list of `first` and then `rest`.
    pub(crate) fn new(first: Arc<Error>, rest: impl IntoIterator<Item = Arc<Error>>) -> Failures {
        Failures {
            members: std::iter::once(first).chain(rest).collect(),
        }
    }

    /// The list of `members`, or `None` when there are none.
    pub(crate) fn collect(members: impl IntoIterator<Item = Arc<Error>>) -> Option<Failures> {
        let mut members = members.into_iter();
        let first = members.next()?;
        Some(Failures::new(first, members))
    }

    /// The first failure, the one [`Error::source`](std::error::Error::source) of a list gives.
    pub fn first(&self) -> &Arc<Error> {
        &self.members[0]
    }

    /// Every failure, in order. The iterator's length is the count.
    pub fn iter(&self) -> std::slice::Iter<'_, Arc<Error>> {
        self.members.iter()
    }

    /// `first` and then `second`, whichever of them there are.
    pub(crate) fn merged(first: Option<Failures>, second: Option<Failures>) -> Option<Failures> {
        match (first, second) {
            (Some(first), Some(second)) => Some(first.extended(second.members.into_vec())),
            (first, None) => first,
            (None, second) => second,
        }
    }

    /// This list, then `more`.
    fn extended(self, more: impl IntoIterator<Item = Arc<Error>>) -> Failures {
        Failures {
            members: self.members.into_vec().into_iter().chain(more).collect(),
        }
    }

    /// The `source` of the error a site returns for this list: its one member, or a
    /// [`Error::Several`] of them when there are two or more.
    pub(crate) fn into_cause(self) -> Arc<Error> {
        if self.members.len() == 1 {
            return self.members.into_vec().remove(0);
        }
        Arc::new(Error::Several(self))
    }
}

/// The crate's top-level error type.
///
/// `#[non_exhaustive]`: the crate is still growing failure modes, so callers carry a
/// wildcard arm rather than have each new variant break them.
///
/// # Display says one layer
///
/// The `Display` of an error says only its own layer's words; what caused it is its
/// [`source`](std::error::Error::source). To print a whole error, causes and every failure of a
/// list included, use [`Report`]: `Report::new(&e)`. An [`Error::Io`] reads `an I/O operation
/// failed`; the `io::Error` below it has the OS's words.
///
/// # Other failures of a call
///
/// When a call failed more than once, its answer is one error, and the call's other failures may be
/// below that error's `source()`. So the OS code [`first_os_code`] gives may be another failure's, not
/// the answer's own cause's: an answer with no cause of its own gives the first other failure's.
/// Classify by the variant, not by the code.
///
/// An [`Error::Io`] has no place for other failures. A call answers it as it is and logs its other
/// failures at warn, or, where it cannot answer an `Io`, puts it below an [`Error::Unassessable`]. That
/// `Unassessable` may have a cause of its own: the `Io` is then one of its other failures, after that
/// cause, and the rule above decides the code.
///
/// # The OS code
///
/// The OS code of a failure may sit on an `io::Error` down the `source()` chain of any variant,
/// below context cosca added. [`first_os_code`] reads it, and says which code it gives for an error
/// that holds several causes.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    Quote(QuoteError),
    /// An I/O error. Its `Display` is fixed; the [`io::Error`](std::io::Error) is its `source()`.
    Io(std::io::Error),
    /// An operation isn't available on this platform / in this build.
    ///
    /// # A refused `pidfd_open` or `openat2` on Linux
    ///
    /// A call is refused when it answers an errno that only a seccomp filter or an LSM can produce
    /// for that call (or `ENOSYS`, an old kernel). Each call has its own set, below. The errno is
    /// the error's `source`, so [`first_os_code`] finds it.
    ///
    /// ## `pidfd_open`
    ///
    /// Every Linux operation that opens a process by identity needs a pidfd (kernel 5.3 or
    /// later): [`Process::open`](crate::Process::open), [`open_pid`](crate::Process::open_pid)
    /// and [`current`](crate::Process::current), their `tokio` twins, and the by-identity acts of
    /// a `tokio::Child` (`terminate`, `graceful_shutdown`). A
    /// [`Child`](crate::Child) acts through its own handle and needs none. When
    /// `pidfd_open` is refused they fail with this variant, with `op` `process open` and
    /// `detail` naming the errno. An open [`Process`](crate::Process) holds its pidfd, so none of
    /// its acts can be refused later.
    ///
    /// - `ENOSYS`: the kernel predates 5.3, or a seccomp filter hides the syscall.
    /// - `EPERM` and `EACCES`: the kernel's own `pidfd_open` never returns them, so a seccomp
    ///   filter or an LSM is answering.
    /// - `ENODEV`: documented by `pidfd_open(2)` for a kernel without the anonymous-inode
    ///   filesystem. Such a kernel fails at boot, so in practice a filter or LSM is answering;
    ///   either way no pidfd is possible.
    ///
    /// A failure that is not a refusal is the call's own, with its errno, and depends on the
    /// operation:
    ///
    /// - from [`Process::open`](crate::Process::open) and [`open_pid`](crate::Process::open_pid)
    ///   (and their `tokio` twins) it is [`Error::Io`] whose `io::Error` is named for the call
    ///   (`pidfd_open`, `pidfs_ino`, `poll`), with the errno below it; the inode read (`pidfs_ino`) and `poll` of a
    ///   pidfd are never refusals;
    /// - from an identity read or a tree walk it is [`Error::Unassessable`] carrying the errno.
    ///
    /// ## `openat2`
    ///
    /// The checked `/proc` view needs `openat2` (the kernel needs 5.6), refused with `ENOSYS`,
    /// `EPERM` or `ENODEV`, as above. `EACCES` is not a refusal here: it is also the kernel's own
    /// answer to a `/proc` that may not be opened, so it stays [`Error::Unassessable`] carrying
    /// `EACCES`, as does any other failure of the call. A refused `openat2` fails with this
    /// variant naming `openat2` from:
    ///
    /// - a by-pid identity read, wait or kill;
    /// - [`Process::open`](crate::Process::open) and [`open_pid`](crate::Process::open_pid) below Linux
    ///   6.9, of a process that runs (one that has exited is `Ok(None)`);
    /// - `parent` and `children` of a [`ProcessId`](crate::identity::ProcessId);
    /// - the group listing of a [`ProcessGroup`](crate::Containment::ProcessGroup) or
    ///   [`Session`](crate::Containment::Session) child's `kill_tree` (and `send_kill_tree`,
    ///   `terminate_tree`). The group's signal was sent before the listing, and the `detail` says what
    ///   it reached: the group, its leader alone, or no member. Either way the check of the members,
    ///   any `SIGKILL` resend to them and the wait for them were not made;
    /// - the process-table walk behind a [`TreeWalk`](crate::Containment::TreeWalk) containment's
    ///   `kill_tree` and `hard_kill`;
    /// - a spawn, where the identity is read through the view;
    /// - [`contain`](crate::Command::contain) on an elevated command, where the probe's read or open of
    ///   a process's cgroup is refused.
    ///
    /// A refusal met after the view opened (a seccomp filter installed mid-scan) is the same: the
    /// refusing errno is the `source`, and the failure of the pid it was met beside, if any, a
    /// second cause.
    ///
    /// `spawn` (sync and `tokio`) needs a pidfd for its child too, and takes it from the
    /// `clone(CLONE_PIDFD)` that makes the child, so it calls no `pidfd_open`. When that clone is
    /// refused with `ENOSYS` or `EPERM` (a seccomp filter that blocks it), the spawn is this variant
    /// with `op` `spawn`, the refusing errno as its `source`, and no child was made: the program did
    /// not run. A kernel before 5.2 (below the 5.6 floor) ignores `CLONE_PIDFD`, so its `clone` makes a
    /// child with no pidfd:
    /// the spawn is the same variant (`ENOSYS`), but that child runs the program, unsupervised and
    /// never reaped (cosca never reaps by pid).
    ///
    /// A process that is gone (`ESRCH`, or `EINVAL`/`ENOENT`
    /// for a non-leader thread) is not an error: the operation reports it as exited.
    Unsupported {
        op: String,
        platform: &'static str,
        detail: String,
        source: Option<Arc<Error>>,
    },
    /// A containment mechanism could not be established, or could not tear the tree down: a member
    /// confirmed running, a failed `killpg` or kill write, or the mechanism's own stale bookkeeping.
    ///
    /// A [`Strongest`](crate::ContainMode::Strongest) spawn (on Windows a
    /// [`Session`](crate::ContainMode::Session) one too) returns it when the mechanism the
    /// host offers cannot be set up (the cgroup leaf, the fd marker, or on Windows the Job Object
    /// the child cannot be assigned to): the program did not run, and `detail` names the
    /// mechanism. On Windows that holds when the spawn has proved from the process that the root never
    /// ran; otherwise this error is the `source` of an [`Error::MayHaveStarted`], and its `detail`
    /// says that it could not be shown that the program did not run. A
    /// [`BestEffort`](crate::ContainMode::BestEffort) spawn returns it on Linux too, for a child
    /// that sent no report of its placement in its cgroup leaf and so never ran the program.
    Containment {
        detail: String,
        source: Option<Arc<Error>>,
    },
    /// The calling process has no attached console, so Windows' console-group graceful
    /// signal (`CTRL_BREAK`) cannot be delivered — the caller is a GUI-subsystem binary,
    /// a service, or was spawned detached. Every graceful op that reaches a console group is
    /// affected, lone and tree alike; `kill` and `kill_tree` need no console, and a lone or
    /// nested child that has no `kill_tree` still has `kill`.
    NoConsole {
        detail: String,
    },
    /// Privilege elevation could not be completed at runtime.
    Elevation {
        kind: ElevationErrorKind,
        detail: String,
        source: Option<Arc<Error>>,
    },
    /// The OS refused to establish whether the target process exists or is running, so the
    /// operation was not performed. Distinct from a failure of the operation: nothing is
    /// known to have gone wrong with the target — the caller was not allowed to look.
    ///
    /// **From a spawn, this variant comes inside [`Error::MayHaveStarted`] when the program may have
    /// started.** The child is then torn down, or handed back when it cannot be. On macOS a spawn
    /// returns it bare when a unique id could not be read, and the program did not start: this
    /// process's own, before any child is made, or the new child's, which ends before its `exec` and is
    /// left unreaped (a warning names its pid).
    ///
    /// Typically an unprivileged caller querying a service, or a parent that cannot open
    /// its own elevated child. Also covers the crate's own refusal to act on a target it
    /// cannot address safely — a pid that names a process *group* rather than a single
    /// process, or one the handle no longer pins against reuse — where nothing was asked of
    /// the OS at all; those carry no `source`.
    Unassessable {
        detail: String,
        source: Option<Arc<Error>>,
    },
    /// A timeout the caller gave a call ran out before what the call waited for happened, as
    /// [`Child::terminate_timeout`](crate::Child::terminate_timeout),
    /// [`Child::graceful_shutdown_timeout`](crate::Child::graceful_shutdown_timeout), their tree and `tokio`
    /// twins, [`Child::kill_tree_timeout`](crate::Child::kill_tree_timeout),
    /// [`Process::kill_tree_timeout`](crate::Process::kill_tree_timeout) and
    /// [`Process::graceful_shutdown_tree_timeout`](crate::Process::graceful_shutdown_tree_timeout) give one. The call
    /// stopped waiting at the timeout: what it waited for may still happen, or may have.
    ///
    /// `members`: what the call was waiting for and did not see exit, empty where nothing is named. From
    /// [`terminate_timeout`](crate::Child::terminate_timeout)'s `wait_exit`: the root, when it has an identity. From
    /// the console-event proxy: empty. From a graceful shutdown: see
    /// [`Child::graceful_shutdown_timeout`](crate::Child::graceful_shutdown_timeout) and
    /// [`Child::graceful_shutdown_tree_timeout`](crate::Child::graceful_shutdown_tree_timeout). From a tree kill:
    /// see [`Process::kill_tree_timeout`](crate::Process::kill_tree_timeout) and
    /// [`Child::kill_tree_timeout`](crate::Child::kill_tree_timeout). `detail` says what
    /// was waited for, with the pid where there is one. `source` is what went wrong below the timeout, if anything:
    /// from a graceful shutdown, the call's other failures (the sweep's, the refused cooperative signal's, the grace
    /// wait's, a member whose exit could not be observed, a last look at the root that failed).
    ///
    /// A call that runs a stop action answers the action's errors as they are, so a graceful shutdown may answer a
    /// `TimedOut` from a call the action made with a timeout of its own. A timed one goes on to the kill instead once
    /// its own timeout has cut a wait of the action: see
    /// [`graceful_shutdown_timeout`](crate::Child::graceful_shutdown_timeout).
    ///
    /// The ids are identities, not pins, as [`ChildFate::Running`]'s: check one ([`ProcessId::is_alive`])
    /// before acting on it.
    ///
    /// [`ProcessId::is_alive`]: crate::identity::ProcessId::is_alive
    TimedOut {
        detail: String,
        members: Vec<crate::identity::ProcessId>,
        source: Option<Arc<Error>>,
    },
    /// The deadline of a [`Child::communicate_timeout`](crate::Child::communicate_timeout) (or its `tokio`
    /// twin) passed, and one or more of its streams had failed. `partial` is what the call moved, exactly as
    /// [`CommunicateOutcome::TimedOut`](crate::CommunicateOutcome::TimedOut)'s, with what a failed output gave
    /// before it failed, and the pipes still open stay with the handle, so a next call goes on from there.
    /// `source` is the streams' failures, each naming its stream (`stdout: ...`).
    Communicate {
        partial: crate::PartialOutput,
        source: Arc<Error>,
    },
    /// A tree-walk kill killed what it could and left members running, one or more. Each of `members`
    /// is an [`Error::MemberNotKilled`], in the order the walk found them. `others` holds the call's
    /// failures besides the members left: a walk that could not be made,
    /// or found no root, over members the handle holds, which an earlier kill left or a `SIGTERM` walk
    /// reached, and which this call's kill by identity did not end (the walk's [`Error::Unassessable`]
    /// or [`Error::Unsupported`]; the call returns this variant in place of the `Unassessable` that
    /// means nothing was killed); a walk that could not read a process the handle holds as a member, so that
    /// what it started was not looked for (an [`Error::Unassessable`]); and, from a graceful tree call, its
    /// refused cooperative signal and its failed grace wait. It is one error, or an [`Error::Several`] of them
    /// in the order they happened. Its `source` is the first member.
    ///
    /// Comes from the `TreeWalk` mechanism's `kill_tree` and `graceful_shutdown_tree`, and from
    /// [`Process::kill_tree`](crate::Process::kill_tree) and its `graceful_shutdown_tree`, which walk
    /// the tree. A `TreeWalk` handle's retry kills the members it left again by identity (see
    /// [`Child::kill_tree`](crate::Child::kill_tree) for what a handle remembers). `Process::kill_tree` walks
    /// again and keeps nothing between calls.
    ///
    /// **macOS.** There [`ContainMode::TreeWalk`](crate::ContainMode::TreeWalk) is the fd marker's
    /// sweep, which reports a member it could not reach as [`Error::Containment`] or
    /// [`Error::Unassessable`] without a `source`. This variant comes from the ppid walk alone:
    /// `Process::kill_tree`, and a `TreeWalk` handle on Linux and Windows.
    MembersLeft {
        members: Failures,
        others: Option<Arc<Error>>,
    },
    /// A member a tree-walk kill left running, and why it was not killed: its identity could not be
    /// read, at the walk or when the kill came ([`Error::Unassessable`], or [`Error::Unsupported`] when
    /// the OS refuses the pidfd the identity is read through), or the OS refused the kill
    /// ([`Error::Io`], whose OS code, which [`first_os_code`] reads, is the refusal's, as
    /// for [`Process::kill`](crate::Process::kill)). On Linux, any other error that opening the
    /// member's pidfd finishes with is wrapped as [`Error::Unassessable`], the error its source. It is a member of an
    /// [`Error::MembersLeft`]. It also names a root that a [`Child::kill_tree`](crate::Child::kill_tree)
    /// killed through its own handle and could not kill, beside what the walk came to.
    ///
    /// Its text names the pid; the cause is its `source`.
    MemberNotKilled {
        pid: u32,
        source: Arc<Error>,
    },
    /// Two or more failures of one operation, held as the `source` of the variant the failing site
    /// returns: what failed decides that variant, not how many things did. [`Failures::first`] is
    /// this error's own `source`.
    Several(Failures),
    /// The pid names a live thread that is not its process's thread-group leader, so it is not
    /// a process that can be waited on or signalled as one (on Linux, `pidfd_open` refuses it).
    /// Not "gone": the thread is running. `source` is the refusal, an [`Error::Io`]; compare its OS
    /// code ([`first_os_code`]), not the message.
    NotThreadGroupLeader {
        pid: u32,
        detail: String,
        source: Arc<Error>,
    },
    /// The session that stored process ids are relative to could not be read, or is another one: see
    /// [`SessionErrorKind`]. `source` is the cause of a failed read.
    Session {
        kind: SessionErrorKind,
        detail: String,
        source: Option<Arc<Error>>,
    },
    /// A spawn failed, and the program may have started: retrying it may run it twice. `source` is
    /// what failed, and `fate` is what the failed spawn did with its child (`detail` says more of it,
    /// where `fate` does not say it all).
    ///
    /// Every error a spawn returns answers whether the program could have started, meaning the
    /// child reached `exec` (on Windows: `CreateProcess` or `ShellExecuteEx` succeeded; a suspended
    /// root ended before its first resume did not start). This variant says it may have. Any other
    /// variant from a spawn says it did not, and cosca has proved it (on Windows, for such a root: its
    /// initial thread is still suspended, it has no other thread, and the loader has not initialised
    /// it). Where cosca cannot prove it, the answer is this variant:
    ///
    /// - every failure after `exec`, such as an identity read that finds the child gone, a
    ///   containment attach (one that needs the child's identity fails with the error of the read
    ///   the OS refused), or a password write to the elevation backend;
    /// - on Windows, a strict spawn whose root cannot be put in its Job Object and is not proved never
    ///   to have run: `source` is an [`Error::Containment`] naming the Job Object, whose own `detail`
    ///   says what the proof saw (`detail` here says only what the teardown did beyond `fate`) and whose
    ///   source is the failed assignment;
    /// - on macOS, a child whose status channel did not reach this process, or could not be read to its
    ///   end. At this process's descriptor limit, `source` names `RLIMIT_NOFILE` or carries `EMFILE`.
    ///
    /// `Command::output`, `status` and `read`, sync and tokio, return this variant for every
    /// failure after their spawn succeeded. They tear the child down then, as its drop would (see
    /// `kill_on_drop`), and the fate says what that did; `read`'s invalid UTF-8 comes after the exit
    /// was collected (`Reaped`). When their teardown cannot end the child (a refused kill, or an
    /// elevation front, which is sent none) and it is not known to have been collected, they
    /// return it in `unreaped`; a tokio method's is dropped without blocking (see
    /// [`Unreaped`](crate::Unreaped)). A child whose job's kill is refused (Windows) is not one of
    /// them: the job's close ends it, and the fate is `Killed`.
    /// [`SuspendedChild::resume`](crate::SuspendedChild::resume) and its tokio twin hand a child back
    /// only when the job's kill ended it but the wait for its exit failed (Windows, the disarm
    /// refusal): a frozen child they could not kill after a failed release is left running,
    /// with `unreaped` `None` and `fate` `Running`, since its thread may stay frozen, so waiting for
    /// it could block for ever.
    ///
    /// A failed spawn, sync or tokio, hands back the child when the spawn or run could not end it:
    /// on Linux, when the identity read or the attach fails after the clone (an attach failure
    /// that proves the program never ran hands nothing back: it is not this variant), on macOS,
    /// when the identity read or the attach fails, or when the child's status channel was lost or could
    /// not be read to its end, on every Unix,
    /// when the elevation backend's password write fails, and on Windows, when a `kill_on_drop(false)` child's job
    /// refuses the disarm and the job's kill ended it but the wait for its exit failed, or when a UAC child whose pid
    /// could not be read ([`ElevationErrorKind::Untracked`]) is refused its kill. Dropping such an error blocks until
    /// the child exits (see [`Unreaped`](crate::Unreaped)).
    ///
    /// On macOS, a spawn that fails on the child's status channel or its identity check also kills the
    /// holders of the child's fd marker, if the child is a contained root with one, or the descendants of a
    /// [`TreeWalk`](crate::ContainMode::TreeWalk) root with none. An elevation front is sent nothing.
    ///
    /// A macOS child whose unique id never reached this process cannot be shown to be ours. It is not
    /// handed back (`unreaped` is `None`), nor signalled or waited for by its pid, which the `detail` names,
    /// and cosca never collects its exit. `fate` is `Killed` when the child was killed among its own
    /// marker's holders and all of them were seen to exit, and `Running` otherwise.
    ///
    /// On Windows, a failed `ShellExecuteEx` launch is classified by its error (see `runas_failure`).
    ///
    /// A spawn that returns this error does not log it above `debug`; one whose future was dropped logs it
    /// once at `warn`. Two things are warned of beside the error all the same: a process that the macOS fd
    /// marker's sweep could not read or signal, and a cgroup leaf that could not be removed.
    MayHaveStarted {
        fate: ChildFate,
        /// Whether the child is an elevation front (`sudo`, `doas`, `osascript`), whose elevated
        /// program may outlive it: `fate` is then about the front only (see [`ChildFate`]), and the
        /// message says so. A pkexec child is the program itself, so this is `false` for it.
        wrapper_elevated: bool,
        /// What the failed spawn did with its child, beyond `fate` and the failures in `cleanup`: which
        /// front the child is and why it was sent nothing (not of one known to have ended), the pid of a
        /// child left with no identity in `fate`, what of its tree was not killed, where a child in
        /// `unreaped` goes. `None` when they say it all. `Display` says it after the fate; the cause is
        /// `source`.
        detail: Option<String>,
        source: Arc<Error>,
        /// The child itself, when the spawn could not end it and hands it to the caller; see
        /// [`Unreaped`](crate::Unreaped) for how to settle it. Then `fate` is the one of a child that
        /// is not known to have been collected: [`ChildFate::Running`], [`ChildFate::Unknown`] when
        /// the look at it failed, or [`ChildFate::Killed`] when the wait for it failed after the kill.
        /// A `Running` fate carries the child's own identity, except where the identity read failed
        /// (`id: None`). Dropped while its thread is panicking, it is given up, not waited for.
        unreaped: Option<Box<crate::Unreaped>>,
        /// The failures of the teardown the failed spawn ran on its child, when something in it
        /// failed: a refused kill of a child not known to have ended, a failed wait, the members a tree kill
        /// left. Also a tree kill that was skipped, and a tree that no kill vouches for, each as an
        /// [`Error::Unassessable`]: members may still run. In the order they happened. Not in `source` (the
        /// cause alone); they come beside it, as an exception's context does beside its cause. `Display` says
        /// that the teardown failed too and how many failures are here; [`Report`] prints them in full.
        cleanup: Option<Failures>,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Quote(_) => f.write_str("argument parsing failed"),
            Error::Io(_) => f.write_str("an I/O operation failed"),
            Error::Unsupported {
                op, platform, detail, ..
            } => write!(f, "{op} is not supported on {platform}: {detail}"),
            Error::Containment { detail, .. } => write!(f, "process containment failed: {detail}"),
            Error::NoConsole { detail } => {
                write!(f, "no attached console for the graceful console-group signal: {detail}")
            }
            Error::Elevation { kind, detail, .. } => write!(f, "elevation failed ({kind}): {detail}"),
            Error::Unassessable { detail, .. } => {
                write!(f, "could not determine the target process's state: {detail}")
            }
            Error::TimedOut { detail, .. } => write!(f, "the timeout the call was given ran out: {detail}"),
            Error::Communicate { .. } => f.write_str("a stream of communicate failed before its deadline passed"),
            Error::MembersLeft { members, .. } => match members.iter().len() {
                1 => f.write_str("1 member of the tree was left running"),
                n => write!(f, "{n} members of the tree were left running"),
            },
            Error::MemberNotKilled { pid, .. } => write!(f, "pid {pid} was not killed"),
            Error::Several(failures) => write!(f, "{} failures", failures.iter().len()),
            Error::NotThreadGroupLeader { pid, detail, .. } => {
                write!(f, "pid {pid} names a live thread, not a thread-group leader; {detail}")
            }
            Error::Session { kind, detail, .. } => write!(f, "process identity session: {kind}: {detail}"),
            Error::MayHaveStarted {
                fate,
                wrapper_elevated,
                detail,
                cleanup,
                ..
            } => {
                write!(
                    f,
                    "the program may have started, and {fate}{}",
                    elevated_note(fate, *wrapper_elevated)
                )?;
                if let Some(detail) = detail {
                    write!(f, "; {detail}")?;
                }
                match cleanup.as_ref().map(|failures| failures.iter().len()) {
                    None => Ok(()),
                    Some(1) => f.write_str("; its teardown failed too (1 failure, in `cleanup`)"),
                    Some(n) => write!(f, "; its teardown failed too ({n} failures, in `cleanup`)"),
                }
            }
        }
    }
}

impl std::error::Error for Error {
    /// The cause the variant holds; of a [`Error::Several`] and an [`Error::MembersLeft`], their first
    /// member.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Quote(e) => Some(e),
            Error::Io(e) => Some(e),
            Error::Unsupported { source, .. }
            | Error::Containment { source, .. }
            | Error::Elevation { source, .. }
            | Error::Unassessable { source, .. }
            | Error::TimedOut { source, .. }
            | Error::Session { source, .. } => source.as_deref().map(|source| source as _),
            Error::NoConsole { .. } => None,
            Error::MemberNotKilled { source, .. }
            | Error::Communicate { source, .. }
            | Error::NotThreadGroupLeader { source, .. }
            | Error::MayHaveStarted { source, .. } => Some(&**source),
            Error::MembersLeft { members: failures, .. } | Error::Several(failures) => Some(&**failures.first()),
        }
    }
}

impl From<QuoteError> for Error {
    fn from(e: QuoteError) -> Error {
        Error::Quote(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e)
    }
}

impl Error {
    /// The list of failures this error holds, for a layer of [`Report`]: an [`Error::Several`] and an
    /// [`Error::MembersLeft`] have one, and an [`Error::MayHaveStarted`] its `cleanup`, if it has any.
    pub(crate) fn failures(&self) -> Option<&Failures> {
        match self {
            Error::Several(failures) | Error::MembersLeft { members: failures, .. } => Some(failures),
            Error::MayHaveStarted { cleanup, .. } => cleanup.as_ref(),
            _ => None,
        }
    }

    /// An [`Error::MembersLeft`] of `members`, each a [`Error::MemberNotKilled`] (asserted in debug), with
    /// the `others` of the call's failures that name no member.
    pub(crate) fn members_left(members: Failures, others: Option<Arc<Error>>) -> Error {
        debug_assert!(
            members
                .iter()
                .all(|member| matches!(**member, Error::MemberNotKilled { .. })),
            "every member of a MembersLeft is a MemberNotKilled: {members:?}"
        );
        Error::MembersLeft { members, others }
    }
}

/// What a spawn that failed after its program may have started did with its child: the `fate` of
/// [`Error::MayHaveStarted`] (see [`Error::fate`]).
///
/// It is about the child cosca spawned. Behind an elevation front (`sudo`, `doas`, `osascript`)
/// that child is usually the front, and the elevated program its own child, which cosca never
/// signals: `Reaped`, `Killed` and `Gone` say the front is not running, not that the program is
/// not. A front that had exited by itself is `Reaped` while the program it launched may still run.
/// (A pkexec child is the program itself.) Descendants of a contained child are not covered
/// either; the containment's own teardown is.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildFate {
    /// cosca collected the child's exit: it killed the child, or found it had exited, and reaped it.
    /// The child is not running; behind an elevation front, the elevated program may be (see the
    /// type's doc).
    Reaped,
    /// The child is dead or dying, but cosca did not collect its exit, and cosca's kill was delivered
    /// (or the child had exited by itself): the wait for it failed, someone else collected its exit
    /// or holds its zombie after the kill, a Windows child was terminated and not waited for, or a
    /// containment teardown ended it. Behind an elevation front, the elevated program may still
    /// run.
    Killed,
    /// The child may still be running: cosca left it alone (an elevation front, which it never
    /// signals, a child it could not show to be its own, or one `kill_on_drop(false)` keeps) or
    /// could not kill it. Either may come back to the caller: see the `unreaped` field of
    /// [`Error::MayHaveStarted`].
    ///
    /// `id` is its identity when the spawn had read one, and `None` when the failure came before
    /// that read (an identity that could not be read, or a macOS child whose unique id never came). It is an
    /// identity, not a pin: the child may exit and be reaped, and its pid reused. Check it before acting on it ([`ProcessId::is_alive`]), or open it ([`Process::open`](crate::Process::open)),
    /// whose acts reach only that process; never signal its number by itself.
    ///
    /// [`ProcessId::is_alive`]: crate::identity::ProcessId::is_alive
    Running { id: Option<crate::identity::ProcessId> },
    /// Someone else reaped the child, or its zombie is held by another process (on macOS, launchd
    /// holds a tracer-orphaned child's zombie), so cosca could not collect it, and cosca delivered
    /// no kill: a child that was gone already, or not ours, when cosca came to it. (One cosca killed
    /// and found collected is [`Killed`](ChildFate::Killed).) The child is not running; behind an elevation front, the elevated program may be (see the type's doc).
    Gone,
    /// cosca cannot say what became of the child.
    Unknown,
}

impl std::fmt::Display for ChildFate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildFate::Reaped => f.write_str("its child was reaped"),
            ChildFate::Killed => f.write_str("its child was killed, its exit not collected"),
            ChildFate::Running { id: Some(id) } => write!(f, "its child, pid {}, may still be running", id.pid()),
            ChildFate::Running { id: None } => f.write_str("its child may still be running"),
            ChildFate::Gone => f.write_str("its child had been reaped by someone else"),
            ChildFate::Unknown => f.write_str("what became of its child is unknown"),
        }
    }
}

impl ChildFate {
    /// Whether the child is known to have ended, or to be ending: it is dead, or a kill reached it.
    pub(crate) fn is_end(&self) -> bool {
        match self {
            ChildFate::Reaped | ChildFate::Killed | ChildFate::Gone => true,
            ChildFate::Running { .. } | ChildFate::Unknown => false,
        }
    }
}

/// What [`Error::MayHaveStarted`] appends to the fate of an elevation front: the elevated program
/// behind it may still run, whenever the fate says the front is not running.
fn elevated_note(fate: &ChildFate, wrapper_elevated: bool) -> &'static str {
    if wrapper_elevated && fate.is_end() {
        " (an elevated program behind it may still run)"
    } else {
        ""
    }
}

/// An `io::Error` of `source`'s own kind that says `context` and nothing else, with `source` as its
/// [`source`](std::error::Error::source), so its OS code survives: several codes share one
/// [`std::io::ErrorKind`], and the code is what tells a caller which failure it was.
pub(crate) fn io_context(context: impl Into<String>, source: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        source.kind(),
        IoContext {
            context: context.into(),
            source: IoContextSource::Io(source),
        },
    )
}

/// [`io_context`] over a cause that is an [`Error`]. An [`Error::Io`] is its `io::Error`, as
/// [`io_context`] holds it: its kind is kept and no layer of a cosca `Error` is added. Any other
/// cause, a list above all, is a layer of the chain, of kind [`Other`](std::io::ErrorKind::Other), so
/// a `source()` walk reaches every member: std's `io::Error` skips its payload as a layer, so a
/// list held as that payload would show its first member only.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn io_context_over(context: impl Into<String>, cause: Error) -> std::io::Error {
    match cause {
        Error::Io(source) => io_context(context, source),
        cause => std::io::Error::other(IoContext {
            context: context.into(),
            source: IoContextSource::Cosca(cause),
        }),
    }
}

/// [`io_context`] for a cause that may be absent: without one, an `io::Error` of kind
/// [`Other`](std::io::ErrorKind::Other) that says `context`.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn io_context_or_other(context: impl Into<String>, cause: Option<std::io::Error>) -> std::io::Error {
    match cause {
        Some(cause) => io_context(context, cause),
        None => std::io::Error::other(context.into()),
    }
}

/// `e` as the `io::Error` std reports for the same failure: a `HRESULT_FROM_WIN32` code unwrapped to
/// its Win32 code, which `raw_os_error()` and `kind()` classify. Every `windows::core::Error` that
/// becomes an `io::Error` goes through here: the `windows` crate's own conversion keeps the HRESULT
/// (`0x8007xxxx`), which `kind()` cannot classify and which differs from what std returns. Clippy
/// cannot ban the `windows` crate's conversion (see `clippy.toml`); review catches a bare `.into()`,
/// `io::Error::from` or `?`.
#[cfg(windows)]
pub(crate) fn win32_io_error(e: windows::core::Error) -> std::io::Error {
    let code = e.code().0 as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        std::io::Error::from_raw_os_error((code & 0xFFFF) as i32)
    } else {
        std::io::Error::from_raw_os_error(code as i32)
    }
}

/// `status` as the `io::Error` std would report for the Win32 code it maps to
/// (`RtlNtStatusToDosError`). The mapping is lossy: the exact `NTSTATUS` is not kept, and one with
/// no Win32 code maps to `ERROR_MR_MID_NOT_FOUND`, in which case the status is logged at `debug`.
#[cfg(windows)]
pub(crate) fn nt_io_error(status: windows::Win32::Foundation::NTSTATUS) -> std::io::Error {
    // SAFETY: a pure status-to-code mapping.
    let code = unsafe { windows::Win32::Foundation::RtlNtStatusToDosError(status) };
    if code == windows::Win32::Foundation::ERROR_MR_MID_NOT_FOUND.0 {
        log::debug!("NTSTATUS {:#010x} has no Win32 code", status.0 as u32);
    }
    std::io::Error::from_raw_os_error(code as i32)
}

/// `error`, then each of its [`source`](std::error::Error::source)s, outermost first.
pub(crate) fn chain<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> {
    std::iter::successors(Some(error), |e| e.source())
}

/// The [`raw_os_error`](std::io::Error::raw_os_error) of the first layer of `error`'s chain that is
/// an [`io::Error`](std::io::Error) (or an `Arc<io::Error>` or a `Box<io::Error>`) and has one,
/// outermost first; `None` when no layer has one.
///
/// The walk reads only what `source()` lends. std's `io::Error` lends its payload's `source()` and
/// not the payload itself; an error that holds several causes lends its `source()` only (for a list, the
/// first member; [`Failures::iter`] walks a list's members); and what an error keeps beside its
/// `source()` is not read (`MayHaveStarted`'s `cleanup` failures, `MembersLeft`'s `others`).
///
/// The code is whatever the `io::Error` holds. For the errors cosca builds on Windows that is the
/// Win32 code (what [`GetLastError`] reports, or what an `NTSTATUS` maps to), or the `HRESULT` itself
/// for a failure that came as an `HRESULT` with no Win32 code. The function converts nothing: a consumer's own
/// `io::Error::from(windows::core::Error)` keeps its `HRESULT`.
///
/// ```
/// use std::sync::Arc;
/// use cosca::error::{first_os_code, Error};
///
/// // The code is on the `io::Error` below a layer cosca added.
/// let cause = Error::Io(std::io::Error::from_raw_os_error(13));
/// let e = Error::Containment {
///     detail: "could not place the child".into(),
///     source: Some(Arc::new(cause)),
/// };
/// assert_eq!(first_os_code(&e), Some(13));
///
/// let no_code = Error::Io(std::io::Error::other("no code"));
/// assert_eq!(first_os_code(&no_code), None);
/// ```
///
/// [`GetLastError`]: https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-getlasterror
pub fn first_os_code(error: &(dyn std::error::Error + 'static)) -> Option<i32> {
    chain(error).filter_map(io_error).find_map(std::io::Error::raw_os_error)
}

/// The `io::Error` a chain layer is: a bare one, or the one in the `Arc` or `Box` a holder lends as
/// its `source()` (the `Arc` or `Box` forwards its own `source()` past the error it holds, so this
/// layer is the only place that error shows).
fn io_error<'a>(layer: &'a (dyn std::error::Error + 'static)) -> Option<&'a std::io::Error> {
    layer
        .downcast_ref::<std::io::Error>()
        .or_else(|| layer.downcast_ref::<Arc<std::io::Error>>().map(|held| &**held))
        .or_else(|| layer.downcast_ref::<Box<std::io::Error>>().map(|held| &**held))
}

/// The [`Error`] a layer of a chain is: an `Error`, or the `Arc<Error>` a holder keeps its cause as
/// and lends as its `source()`. The `Arc` forwards its `Display` and `source()` to the error it
/// holds, so it is that error's layer; so does a [`StopError`](crate::stop::StopError), which is
/// transparent.
fn layer_error<'a>(layer: &'a (dyn std::error::Error + 'static)) -> Option<&'a Error> {
    layer
        .downcast_ref::<Error>()
        .or_else(|| layer.downcast_ref::<Arc<Error>>().map(|held| &**held))
        .or_else(|| {
            layer
                .downcast_ref::<crate::stop::StopError>()
                .map(crate::stop::StopError::error)
        })
}

/// The [`Error`] whose words a layer prints: its [`layer_error`], or the payload of a layer that is an
/// `io::Error` (`io::Error::other(e)`, [`shared_io`]).
fn cosca_error<'a>(layer: &'a (dyn std::error::Error + 'static)) -> Option<&'a Error> {
    layer_error(layer).or_else(|| io_error(layer)?.get_ref().and_then(|payload| cosca_error(payload)))
}

/// An error as one line: every layer of its `source()` chain, each layer's `Display` joined with
/// `": "`. It is the way to print a whole cosca [`Error`]: `{e}` says one layer, and a `source()`
/// walk shows only the first member of a list and never `cleanup`.
///
/// It takes any error, including a consumer's own whose chain holds a cosca error. A list is found
/// only on a layer held as an [`Error`] or an `Arc<Error>`, or as the payload of an `io::Error`
/// (`io::Error::other(e)`), not behind a `Box<Error>`: such a layer prints as its `Display` and its
/// `source()`.
///
/// ```
/// use cosca::error::{Error, Report};
///
/// let e = Error::Io(std::io::Error::from(std::io::ErrorKind::NotFound));
/// assert_eq!(e.to_string(), "an I/O operation failed");
/// assert_eq!(Report::new(&e).to_string(), "an I/O operation failed: entity not found");
/// ```
///
/// The format, for a list:
///
/// A layer that holds a [`Failures`] ([`Error::Several`], [`Error::MembersLeft`]) is followed by
/// every member's whole chain, `(1) <chain>; (2) <chain>`, and the walk of the layer's own `source`
/// ends there: its first member is one of them. An [`Error::MembersLeft`]'s `others` follow its
/// members, as `; others: <chain>`. A list in a member's chain reads in brackets, so
/// the `;` between its members is not taken for the outer list's: `(1) a: 2 failures: [(1) b; (2) c]; (2) d`
/// is a list of two whose first member holds a list of two.
///
/// An [`Error::MayHaveStarted`] with `cleanup` failures prints its cause's whole chain, then
/// `; cleanup: [(1) <chain>; (2) <chain>]`, and the walk of its own `source` ends there. A list in
/// the cause reads in brackets, as it does in a member. As a member of an outer list, the cause and
/// the cleanup together read in brackets (`(1) <words>: [<cause>; cleanup: [...]]; (2) ...`), so the
/// outer `;` stays the outer list's.
#[derive(Debug)]
pub struct Report<'a>(pub(crate) &'a (dyn std::error::Error + 'static));

impl<'a> Report<'a> {
    /// A [`Report`] of `error`, printed whole by its `Display`.
    pub fn new(error: &'a (dyn std::error::Error + 'static)) -> Self {
        Report(error)
    }

    fn write(
        error: &(dyn std::error::Error + 'static),
        nested: bool,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        for (i, layer) in chain(error).enumerate() {
            if i > 0 {
                f.write_str(": ")?;
            }
            write!(f, "{layer}")?;
            let own = cosca_error(layer);
            if let Some(Error::MayHaveStarted {
                source,
                cleanup: Some(cleanup),
                ..
            }) = own
            {
                f.write_str(if nested { ": [" } else { ": " })?;
                Report::write(&**source, true, f)?;
                f.write_str("; cleanup: [")?;
                Report::write_members(cleanup, f)?;
                return f.write_str(if nested { "]]" } else { "]" });
            }
            let Some(failures) = own.and_then(Error::failures) else {
                continue;
            };
            f.write_str(if nested { ": [" } else { ": " })?;
            Report::write_members(failures, f)?;
            if let Some(Error::MembersLeft {
                others: Some(others), ..
            }) = own
            {
                f.write_str("; others: ")?;
                Report::write(&**others, true, f)?;
            }
            return f.write_str(if nested { "]" } else { "" });
        }
        Ok(())
    }

    /// `(1) <chain>; (2) <chain>`: each member's whole chain, numbered.
    fn write_members(failures: &Failures, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (n, member) in failures.iter().enumerate() {
            if n > 0 {
                f.write_str("; ")?;
            }
            write!(f, "({}) ", n + 1)?;
            Report::write(&**member, true, f)?;
        }
        Ok(())
    }
}

impl std::fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Report::write(self.0, false, f)
    }
}

/// Test-only: the [`Report`] text of `error`.
#[cfg(test)]
pub(crate) fn said(error: &(dyn std::error::Error + 'static)) -> String {
    Report::new(error).to_string()
}

/// Test-only: the members of the first [`Error::Several`] layer of `error`'s chain, if it has one.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn several_in<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<Vec<&'a Error>> {
    chain(error).find_map(|layer| match layer_error(layer)? {
        Error::Several(list) => Some(list.iter().map(|member| &**member).collect()),
        _ => None,
    })
}

/// Test-only: the [`Report`] text of an [`Error::Io`] whose `io::Error` says `cause`.
#[cfg(test)]
pub(crate) fn io_said(cause: impl std::fmt::Display) -> String {
    said(&Error::Io(std::io::Error::other(cause.to_string())))
}

#[derive(Debug)]
struct IoContext {
    context: String,
    source: IoContextSource,
}

/// What an [`IoContext`] says the failure was over.
#[derive(Debug)]
enum IoContextSource {
    Io(std::io::Error),
    /// Linux and Windows only: [`io_context_over`]'s cause that is no [`Error::Io`].
    #[cfg(any(target_os = "linux", windows))]
    Cosca(Error),
}

impl std::fmt::Display for IoContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.context)
    }
}

impl std::error::Error for IoContext {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match &self.source {
            IoContextSource::Io(source) => source as &(dyn std::error::Error + 'static),
            #[cfg(any(target_os = "linux", windows))]
            IoContextSource::Cosca(source) => source,
        })
    }
}

/// Hands out a cause kept by a cloneable holder, shared and never rebuilt: an `io::Error` with a
/// payload becomes one of the same kind over `e` (forwarding its `Display` and `source()`); a bare OS
/// error is copied exactly. std forwards both through the `Arc` and the payload, so [`Report`] prints
/// what `e` said and a coded `io::Error` below it stays a layer: the reason it must not rebuild.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "called only by the POSIX holders of a shared error")
)]
pub(crate) fn shared_io(e: &Arc<std::io::Error>) -> std::io::Error {
    match e.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code),
        None => std::io::Error::new(e.kind(), Arc::clone(e)),
    }
}

/// [`shared_io`] as the `source` of an error: an [`Error::Io`] over the handed-out `io::Error`.
#[cfg(unix)]
pub(crate) fn shared_io_cause(e: &Arc<std::io::Error>) -> Arc<Error> {
    Error::io_cause(shared_io(e))
}

impl Error {
    /// The error of the one member `pid` of a group or leaf, saying `words` of it, with `cause` as its
    /// `source`: an [`Error::Unassessable`] when it could not be assessed (`unassessed`), else an
    /// [`Error::Containment`], for a member that refused or failed.
    #[cfg(unix)]
    pub(crate) fn of_member(pid: u32, words: &str, cause: impl Into<Arc<Error>>, unassessed: bool) -> Error {
        let (detail, source) = (format!("pid {pid}: {words}"), Some(cause.into()));
        if unassessed {
            Error::Unassessable { detail, source }
        } else {
            Error::Containment { detail, source }
        }
    }

    /// Windows has no per-process graceful-termination signal: what a graceful terminate of a lone
    /// process answers there.
    #[cfg(windows)]
    pub(crate) fn terminate_unsupported() -> Error {
        Error::Unsupported {
            op: "graceful terminate (SIGTERM-equivalent)".into(),
            platform: "windows",
            detail: "Windows has no per-process graceful-termination signal; for a contained \
                     child use graceful_shutdown_tree (CTRL_BREAK to the group)"
                .into(),
            source: None,
        }
    }

    /// `e` as the `source` of an error it caused.
    pub(crate) fn io_cause(e: std::io::Error) -> Arc<Error> {
        Arc::new(Error::Io(e))
    }

    /// This error as the failure of `step`, which an [`Error::Io`] names first; any other error
    /// says its own step.
    pub(crate) fn in_step(self, step: &str) -> Error {
        match self {
            Error::Io(e) => Error::Io(io_context(step, e)),
            other => other,
        }
    }

    /// What a failed spawn did with its child, for an error that says the program may have started
    /// ([`Error::MayHaveStarted`]); `None` for any other error, including one that says the program
    /// did not start.
    ///
    /// ```
    /// use cosca::error::{ChildFate, Error};
    ///
    /// fn retry_is_safe(error: &Error) -> bool {
    ///     match error.fate() {
    ///         // The program did not start: running it again runs it once.
    ///         None => true,
    ///         // It may have run, or still be running.
    ///         Some(ChildFate::Running { id: Some(id) }) => {
    ///             eprintln!("pid {} may still be running", id.pid());
    ///             false
    ///         }
    ///         Some(_) => false,
    ///     }
    /// }
    ///
    /// let mut cmd = cosca::Command::new();
    /// cmd.args(["cosca-no-such-program"]);
    /// let error = cmd.spawn().expect_err("no such program");
    /// assert!(retry_is_safe(&error));
    /// ```
    pub fn fate(&self) -> Option<ChildFate> {
        match self {
            Error::MayHaveStarted { fate, .. } => Some(*fate),
            _ => None,
        }
    }

    /// What a tree kill's error holds, for the tests that read it: the members of an
    /// [`Error::MembersLeft`] and then its `others`, or the one error that is no member.
    #[cfg(test)]
    pub(crate) fn left_members(&self) -> Vec<&Error> {
        match self {
            Error::MembersLeft { members, others } => members
                .iter()
                .map(|member| &**member)
                .chain(others.as_deref())
                .collect(),
            other => vec![other],
        }
    }

    /// What a slot variant's `source` holds, for the tests that read it: the members of its
    /// [`Error::Several`], or its one cause; none when it has no cause.
    #[cfg(test)]
    pub(crate) fn failures_below(&self) -> Vec<&Error> {
        match std::error::Error::source(self).and_then(layer_error) {
            Some(Error::Several(list)) => list.iter().map(|member| &**member).collect(),
            Some(cause) => vec![cause],
            None => Vec::new(),
        }
    }

    /// The `source` of an error with `own`, its cause if it has one, and then `peers`, the other
    /// failures of the same operation: the one error when that is one, else an [`Error::Several`].
    /// A `Several` own cause or peer is spliced in as its members, not nested in a list of its own.
    /// Panics when there is neither an own cause nor a peer.
    pub(crate) fn joined_cause(own: Option<Arc<Error>>, peers: impl IntoIterator<Item = Arc<Error>>) -> Arc<Error> {
        Failures::collect(own.into_iter().chain(peers).flat_map(Error::spliced))
            .expect("a cause or a peer")
            .into_cause()
    }

    /// The members of `error` when it is an [`Error::Several`], else `error` alone.
    fn spliced(error: Arc<Error>) -> Vec<Arc<Error>> {
        match &*error {
            Error::Several(list) => list.iter().cloned().collect(),
            _ => vec![error],
        }
    }

    /// This error with `peers`, the other failures of the same operation, kept: its variant and detail
    /// stay, and its `source` becomes its own cause, if it has one, then the peers, as a
    /// [`Error::Several`] when that is two or more ([`joined_cause`](Error::joined_cause)). A
    /// [`Error::Several`] takes them as more members.
    ///
    /// An [`Error::MembersLeft`] takes them as its `others`, never as members, which are processes left
    /// running: before the `others` it has, as one flat list.
    ///
    /// An [`Error::Io`], [`Error::Quote`] and [`Error::NoConsole`] are leaves with no cause to hold
    /// peers: giving them some is a contract breach, asserted in debug, and in release they are returned
    /// as they are. [`with_peers_or_warn`](Error::with_peers_or_warn) is the form for a failure that may
    /// be a leaf.
    pub(crate) fn with_peers(self, peers: impl IntoIterator<Item = Arc<Error>>) -> Error {
        let mut peers = peers.into_iter().peekable();
        if peers.peek().is_none() {
            return self;
        }
        let joined = Error::joined_cause;
        match self {
            Error::Unsupported {
                op,
                platform,
                detail,
                source,
            } => Error::Unsupported {
                op,
                platform,
                detail,
                source: Some(joined(source, peers)),
            },
            Error::Containment { detail, source } => Error::Containment {
                detail,
                source: Some(joined(source, peers)),
            },
            Error::Elevation { kind, detail, source } => Error::Elevation {
                kind,
                detail,
                source: Some(joined(source, peers)),
            },
            Error::Unassessable { detail, source } => Error::Unassessable {
                detail,
                source: Some(joined(source, peers)),
            },
            Error::TimedOut {
                detail,
                members,
                source,
            } => Error::TimedOut {
                detail,
                members,
                source: Some(joined(source, peers)),
            },
            Error::Session { kind, detail, source } => Error::Session {
                kind,
                detail,
                source: Some(joined(source, peers)),
            },
            Error::MemberNotKilled { pid, source } => Error::MemberNotKilled {
                pid,
                source: joined(Some(source), peers),
            },
            Error::Communicate { partial, source } => Error::Communicate {
                partial,
                source: joined(Some(source), peers),
            },
            Error::NotThreadGroupLeader { pid, detail, source } => Error::NotThreadGroupLeader {
                pid,
                detail,
                source: joined(Some(source), peers),
            },
            Error::MayHaveStarted {
                fate,
                wrapper_elevated,
                detail,
                source,
                unreaped,
                cleanup,
            } => Error::MayHaveStarted {
                fate,
                wrapper_elevated,
                detail,
                source: joined(Some(source), peers),
                unreaped,
                cleanup,
            },
            Error::Several(list) => Error::Several(list.extended(peers.flat_map(Error::spliced))),
            Error::MembersLeft { members, others } => {
                // The peers happened before the sweep, so they go before its own failures, flat.
                let own = match others {
                    None => Vec::new(),
                    Some(one) => match &*one {
                        Error::Several(list) => list.iter().cloned().collect(),
                        _ => vec![one],
                    },
                };
                Error::MembersLeft {
                    members,
                    others: Some(
                        Failures::collect(peers.flat_map(Error::spliced).chain(own))
                            .expect("a peer")
                            .into_cause(),
                    ),
                }
            }
            leaf @ (Error::Io(_) | Error::Quote(_) | Error::NoConsole { .. }) => {
                debug_assert!(
                    false,
                    "a leaf has no cause to hold peers, so a site that can have them returns a variant that has \
                     one: {}",
                    Report(&leaf)
                );
                leaf
            }
        }
    }

    /// [`with_peers`](Error::with_peers) for the first failure of a call that cannot return a leaf: an
    /// [`Error::Io`] has no slot for peers, so it goes below an [`Error::Unassessable`] of `detail`
    /// instead, before `peers`. Any other variant keeps itself, with `peers` as its peers.
    pub(crate) fn with_peers_or_unassessable(
        self,
        detail: impl FnOnce() -> String,
        peers: impl IntoIterator<Item = Arc<Error>>,
    ) -> Error {
        if self.has_slot() {
            return self.with_peers(peers);
        }
        let unassessable = Error::Unassessable {
            detail: detail(),
            source: None,
        };
        unassessable.with_peers(std::iter::once(Arc::new(self)).chain(peers))
    }

    /// This error, the first failure of a call that also has `unassessable` to say, with both and `peers` in one:
    /// itself, with `peers` and then `unassessable` as its [peers](Error::with_peers), when it has a slot for them.
    /// A leaf has none: it goes below `unassessable`, before `peers`.
    #[cfg(unix)]
    pub(crate) fn beside_unassessable(self, unassessable: Error, peers: impl IntoIterator<Item = Arc<Error>>) -> Error {
        debug_assert!(
            matches!(unassessable, Error::Unassessable { .. }),
            "{}",
            Report(&unassessable)
        );
        if self.has_slot() {
            return self.with_peers(peers.into_iter().chain([Arc::new(unassessable)]));
        }
        unassessable.with_peers(std::iter::once(Arc::new(self)).chain(peers))
    }

    /// Whether this error can hold the other failures of its call: every variant but a leaf
    /// ([`Error::Io`], [`Error::Quote`], [`Error::NoConsole`]).
    fn has_slot(&self) -> bool {
        !matches!(self, Error::Io(_) | Error::Quote(_) | Error::NoConsole { .. })
    }

    /// This error, the answer of `call`, with `peers`, the call's other failures: below it as its
    /// [`with_peers`](Error::with_peers) when it has a slot for them. A leaf has none, and no variant's
    /// meaning covers what it says failed, so it is the answer as it is, with its OS code, and each peer
    /// is logged at warn through [`Report`], naming `call`.
    pub(crate) fn with_peers_or_warn(self, call: &str, peers: impl IntoIterator<Item = Error>) -> Error {
        let peers = peers.into_iter();
        if self.has_slot() {
            return self.with_peers(peers.map(Arc::new));
        }
        for peer in peers {
            log::warn!(
                "{call}: another failure of the call is not in its error, which has no place for it: {report}",
                report = Report(&peer)
            );
        }
        self
    }

    /// This error as an [`std::io::Error`]: an [`Error::Io`] as it is, any other variant wrapped.
    pub(crate) fn into_io(self) -> std::io::Error {
        match self {
            Error::Io(e) => e,
            other => std::io::Error::other(other),
        }
    }

    /// This error as an `io::Error` that keeps every member of it: an [`Error::Io`] as it is, any other
    /// variant (a list above all) as the layer [`io_context_over`] makes of it, saying `context`.
    #[cfg(target_os = "linux")]
    pub(crate) fn into_io_over(self, context: &str) -> std::io::Error {
        match self {
            Error::Io(e) => e,
            other => io_context_over(context, other),
        }
    }

    /// The `io::Error`s down this error's `source()` chain, outermost first. Under [`io_context`]
    /// and [`with_note`](Error::with_note) the first of them is a code-less wrapper and the OS error
    /// comes below it.
    #[cfg(test)]
    pub(crate) fn io_errors(&self) -> impl Iterator<Item = &std::io::Error> {
        chain(self).filter_map(io_error)
    }

    /// This error with `note` added, variant and kind kept. A variant with a `detail` gets the note
    /// after it; an [`Error::Io`] gets an [`io_context`] layer, so the OS code stays findable. A
    /// spawn's own account of its child belongs in `MayHaveStarted.detail`, not a note. A compound
    /// error ([`Error::MemberNotKilled`], [`Error::MembersLeft`], [`Error::Several`], [`Error::Communicate`]) has no
    /// `detail`: it is asserted in debug never to be given a note.
    pub(crate) fn with_note(self, note: &str) -> Error {
        let append = |detail: String| format!("{detail}; {note}");
        match self {
            Error::Io(source) => Error::Io(io_context(note, source)),
            Error::Unsupported {
                op,
                platform,
                detail,
                source,
            } => Error::Unsupported {
                op,
                platform,
                detail: append(detail),
                source,
            },
            Error::Containment { detail, source } => Error::Containment {
                detail: append(detail),
                source,
            },
            Error::NoConsole { detail } => Error::NoConsole { detail: append(detail) },
            Error::Elevation { kind, detail, source } => Error::Elevation {
                kind,
                detail: append(detail),
                source,
            },
            Error::Unassessable { detail, source } => Error::Unassessable {
                detail: append(detail),
                source,
            },
            Error::TimedOut {
                detail,
                members,
                source,
            } => Error::TimedOut {
                detail: append(detail),
                members,
                source,
            },
            compound @ (Error::MemberNotKilled { .. }
            | Error::MembersLeft { .. }
            | Error::Several(_)
            | Error::Communicate { .. }) => {
                debug_assert!(
                    false,
                    "a note goes in the site's own variant, never to a compound error: {}",
                    Report(&compound)
                );
                compound
            }
            Error::NotThreadGroupLeader { pid, detail, source } => Error::NotThreadGroupLeader {
                pid,
                detail: append(detail),
                source,
            },
            Error::Session { kind, detail, source } => Error::Session {
                kind,
                detail: append(detail),
                source,
            },
            Error::MayHaveStarted {
                fate,
                wrapper_elevated,
                detail,
                source,
                unreaped,
                cleanup,
            } => Error::MayHaveStarted {
                fate,
                wrapper_elevated,
                detail: Some(detail.map_or_else(|| note.to_owned(), append)),
                source,
                unreaped,
                cleanup,
            },
            Error::Quote(e) => {
                debug_assert!(
                    false,
                    "a note is added only to a spawn's error, never a quoting one: {}",
                    Report(&e)
                );
                Error::Quote(e)
            }
        }
    }
}

/// Test-only: assert a user-facing `detail` carries no run of two or more spaces.
///
/// A hard-wrapped string literal that loses its `\` line-continuation bakes the source
/// indentation into the value, and both a variant match and a substring check read right past
/// it. This is the one assertion that sees it.
// Windows-gated with its callers: every refusal detail it guards is behind `cfg(windows)`, so
// off Windows it would be a `pub(crate)` item with no caller, which `-D warnings` rejects.
#[cfg(all(test, windows))]
pub(crate) fn assert_detail_is_not_hard_wrapped(detail: &str) {
    assert!(
        !detail.contains("  "),
        "a run of two or more spaces means a hard-wrapped literal lost its `\\` continuation: {detail:?}"
    );
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod error_tests;
