# Architecture

How cosca is divided into parts, and the rules that decide where new code goes. This describes the
target. Where `main` still differs, the difference is debt, tracked in the issues linked below, and
new code follows this document, not the old shape.

## Rules

1. **One mechanism per concern.** A second copy of a mechanism, helper or seam is a defect, even
   when each copy is correct. Before adding one, find the existing one and extend it, or replace it.
   At run time too, each decision, act and fact has one owner: nothing does the work again because
   the first try might not have worked.
2. **Where code branches on "which kind is this", an abstraction is missing.** The fix is a
   boundary that hides the kinds: a black box with operations and properties, which callers use
   without asking what it is. Elevation backends, containment mechanisms and per-OS process
   handling are each such a boundary.
3. **`#[cfg]` goes only where the consumer is itself platform code.**
   - A method or type that only platform code uses is behind `#[cfg]`, so the compiler rules out
     using it on the wrong platform.
   - A result variant that shared code matches on exists on every platform, with a doc line naming
     the OS that produces it. Shared code then needs no `#[cfg]` arms.
   - Platform is a build-time fact: never check for it at runtime (no downcasts to a platform type).
4. **Sync and async differ only in how they wait.** Policy is written once. The sync and async
   halves are drivers that block on, or register, the same OS objects.
5. **Tests stand at boundaries.** A fake implements a boundary's trait as a table of stated answers
   and models no OS. OS behaviour is tested against real processes on the platform that has it. A
   thread-local hook that answers in the OS's place means a boundary is missing.

## Processes

A question about a _pid_ and a question about a _process you hold_ go to different places:

| Layer                         | Is                                                                                                                                  | Answers                                                                                                    |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| identity module (`ProcessId`) | who a process is: pid plus key (Linux 6.9+: the pidfd's inode; macOS: the unique id; else the start time). `Copy`, serializable     | questions about a number at the time of the read: `exists`, `is_alive`, `created_at`, `parent`, `children` |
| `OsProcess`                   | one black box per OS: any process, named so that pid reuse cannot misdirect an act on it (pidfd, process handle, macOS audit token) | signal, "has it exited, and if not, what to wait on". Never blocks, never caches                           |
| `ProcessHandle`               | an `OsProcess` held open, with what is known of its exit (`ExitFacts`)                                                              | the same questions, from the record once an exit was seen: it then asks and sends nothing                  |
| `OsChild: OsProcess`          | a process this process is the parent of                                                                                             | what only the parent gets: the exit status, the reap, the process group (Linux)                            |
| `OwnedChild`                  | the parent's policy, written once                                                                                                   | observe the exit (a wait reaps nothing), reap once when the handle drops, whether the root is still ours   |
| drivers                       | sync and async                                                                                                                      | the one wait loop: look, else wait on what the look returned                                               |

The identity module asks the kernel through one interface, `Kernel` (`HostKernel` makes the calls;
tests pass a `FakeKernel` of stated answers). The trait exists on every platform, so shared code
takes `&dyn Kernel` with no `#[cfg]`; Linux's and macOS's have the methods, and Windows's has
`terminate` (`TerminateProcess`), `creation_token` (`GetProcessTimes` of a handle the caller holds),
`start_state` (how far a process has got in starting, read through a handle the caller holds; see
`identity/windows/peb.rs`), `processes` (the system's process list, the one the tree walk and the
Job's drain both read) and `in_job` (whether a process is in a given Job Object). Linux's has three for the file-holder query: `descriptors` (the numbers in a thread's `/proc`
descriptor table), `descriptor_file` (which file a descriptor is of) and `share_descriptors` (whether two threads
use one table). A method enters with its first caller. A read that a test answers takes `&dyn Kernel`; code
that runs between fork and exec never does, and stays raw. What the Linux kernel has, a fact no call changes, is a
method too (`pidfd_info`, `send_with_group_flag`), and its call is the ask (`pidfd_info` is the cgroup id's read): `HostKernel` keeps no capability, so no call's answer depends on what another thread has seen (an elevated spawn asks `PIDFD_GET_INFO` on its placement probe's pidfd, before it has a child, and where the ask is refused or answered absent reads `/proc` in its place, one compound placement; every later read of a task's place is that compound again, and so is every group send: a send through the pidfd, then by the number where it is answered `EINVAL`; no route is stored); an answer that says the kernel lacks it (`EINVAL`, `ENOTTY`) is that call's answer, and a filter on the calling thread gives the same, so it keeps nothing; a refused call is that call's answer and is not kept; a test
states it. A path takes the route the answer names, with no fallback when that route fails (the compounds are the exception: a placement read asks the ioctl and, where that is not answered present, `/proc`, and a group send goes through the pidfd and, where that is answered `EINVAL`, by the number).

`holders::of` (which processes use a file; Linux only) is one driver over a per-OS `Question` (`src/holders/`),
which says which pids to look at and what a look at one found. Linux's looks at every process: text in `/proc`
rules out the descriptors of other files, and only one that may be of the file is asked about, because that
question waits for the file's server (`holders/linux.rs`). The driver leaves out the calling process, and the one
identity rule, `holders::proved`, gives an id only where a read before the question and one after it agree. Linux
names a process only with its id: a pid under which it found the file, without that, is counted as refused, and
one whose two reads name two processes is left out.

The OS layer owns the kernel it asks, on every platform. `os_process::open_with(kernel, id)` checks
`id` through `&kernel` and moves the same kernel into the process it returns (`LinuxProcess<K>`,
`WindowsProcess<K>`, `MacosProcess<K>`). `os_process::open_pid_with(kernel, pid)` does the same
for the process holding `pid`. Each child box (`OsChild`) takes its kernel as these do and
lends it through `OsChild::kernel()`. A spawn starts with one kernel (`spawn_with(cmd, kernel)`;
production passes `HostKernel`), erased once at its entry into a `SpawnKernel`, an `Arc<dyn Kernel +
Send>`, so the spawn body below the entry is not generic. The child's box owns it, and the cgroup
leaf, the placement probe's box, the macOS fd marker, the tree walk (`Walker`), the process group
(`Group`) and the Job Object (`JobHandle`) each own a clone of the `Arc`: a tree outlives the box.
A mechanism's `TreeKill` is built over its kernel, so the wait for the members it reached re-opens
them through that kernel. The Job's drain takes the process list through its kernel, and the Group's
kill its listing; the Job asks it whether each process it looks at is a member. The Group's terminate, the
Job's pid list and the drain's other reads still read the host. The
spawn's own reads ask it as `&dyn Kernel`. A foreign
`Process`'s graceful call makes one kernel for the call and every read of it goes through that. A
borrow, a `Box` and an `Arc` of a kernel are kernels, so the walks, which open one process per
member from one borrowed kernel, pass `&dyn Kernel`, and tests move a `FakeKernel` in. `Process` holds a
`ProcessHandle<dyn OsProcess>` and `OwnedChild` a `Box<dyn OsChild>`: the kernel's type stops at the OS layer.

The public types follow the same line:

- `ProcessId` is an identity;
- `Process` is an open handle on any process. It holds a `ProcessHandle`, which owns the OS process
  and the one record of its exit (`ExitFacts`), lends only the record, and is the `OsProcess` that its
  calls and the tree walks ask, so no call goes past the record;
- `Child` is a process you are the parent of.

`OsProcess` exposes something platform-specific in one of three ways, and no other:

- an operation every platform has, as a plain method;
- the platform's native handle, through `os_handle()`, or a `pidfd()` view of it (Linux `Some`,
  macOS `None`) for the consumers that take an optional fd on both Unixes;
- a consumer's own knowledge (cgroup membership, Job Object assignment), which stays with that
  consumer and uses the borrowed handle.

## The stop action

What a child's cooperative stop sends is an action it stores, not a rule inside the call that runs it:

- **The calls run the action and add no send.** `terminate`, `graceful_shutdown`, `terminate_tree` and
  `graceful_shutdown_tree` run the child's action (`Command::graceful_stop`, default `stop::default`) on a
  `StopTarget` that stands for the root or for the tree. The graceful shutdowns go on from what its last
  prepared send recorded: the grace, the sweep and the reap are the call's, never the action's.
- **A prepared send carries its own gates.** Each function of `cosca::stop` applies the rules a send to
  this child is subject to inside itself, so one called directly from an action of the caller's cannot skip
  a gate; the doc of each says which gate applies to which target (`send_signal` for the Unix ones). The
  calls check only that a tree call has a tree, before the action runs.
- **A tree send is the mechanism's route.** A prepared send to a tree target hands the containment
  mechanism its stop; the mechanism does not know an action exists. Under `graceful_shutdown_tree` the
  mechanism's outcome is left as a record on the target, which the call goes on from. On Windows no
  mechanism sends a console event or a window message: the prepared send makes it and hands the mechanism
  its result. A `WM_CLOSE` send, which reaches only the windows it is given, asks the root's windows by
  the child's handle, and gets the tree's other members from the mechanism (`Contains::member_ids`: a
  job's listing, a tree walk's walk, a fake's stated table).
- **The record is also what `terminate` and `terminate_tree` answer from.** Every prepared send, to a root
  or to a tree and whatever it answered, leaves on the target how it went (`SendOutcome`: `Sent`,
  `NotSent`, `NotYet`, `Unknown`); the producer says which (an error found by a check after a send that went
  out is `Sent`; an answer that cannot say whether the event went out is `Unknown`; a proxy that found no
  console for a child that has not connected its console yet is `NotYet`; a send that reached no process,
  an empty group or leaf, a group, leaf or tree walk whose every member refused it, a root whose exit its handle had seen,
  which is sent nothing, or (macOS) a process whose exit had begun, which the kernel took no signal for (both
  `Sent::Exited`), is `NotSent` whatever its answer). A root's
  record names a stop only for a send that went out or may have, so a later error never says a stop was sent
  before it when none was. After the action returns,
  `terminate` and `terminate_tree` read the record, never what the action returned: an `Err` becomes a
  `StopError` with the last prepared send's outcome, or `Unknown` when the action made none. The action
  closures, the prepared sends and the graceful shutdowns keep `Result<(), Error>`. A foreign
  `Process::terminate_tree` (sync and tokio) also answers a `StopError`, though a `Process` has no stop
  action and no record: its outcome is its walk's send (`SendAnswer::outcome`).
- **A call may be given a timeout.** `terminate_timeout` / `terminate_tree_timeout` put a `Deadline` (instant
  plus real or tokio clock) on the `StopTarget`; only the target reads or converts it. The waits for an answer
  (`wait_proxy`, `wait_exit`) end by it; per-wait behavior is in their docs. `graceful_shutdown_timeout` /
  `graceful_shutdown_tree_timeout` are the graceful shutdowns with one `Deadline` for the whole call: the same
  `shutdown_lone` / `shutdown_tree` take it (`None`: no bound) and every wait ends by it. The timeout never stops
  the kill; a wait that runs out answers `Error::TimedOut`, and what was not seen to exit stays with the handle.
  Once the deadline has cut one of the action's waits (`StopTarget::timed_out`, the one maker of a deadline's
  `TimedOut` in an action, records the cut), the call goes on to the kill whatever error the action answers.
  Without a cut, an action's error ends a lone shutdown; for a tree shutdown the table of `Child::after_tree_stop`
  (`src/child/graceful.rs`) says whether it does. A foreign
  `Process`, which has no stop action, takes the same `Deadline` in `kill_tree_timeout` and
  `graceful_shutdown_tree_timeout`: the untimed call's code with a deadline, the kill always sent, `TimedOut` at
  expiry, and nothing kept by the handle. `Child::kill_tree_timeout` is `kill_tree` with that `Deadline` on its
  sweep's wait (`Swept::wait`). The sends are not cut, including the wait for another call's sends to the tree
  (`TreeKilled::claim`).
- **The proxy is a role, with one contract.** The console-event proxy is the host program, or the
  `cosca-ctrl-proxy` executable, started with the environment variable `__COSCA_HELPER=ctrl-proxy`. The
  variable, never the program's arguments, says a process is a helper: `cosca::init_helpers()`, first in
  `main`, reads it, and plays the role the value names (an unknown value is refused, and the program does
  not run). `init_helpers` only reads the variable. The proxy role starts no process; the shim role starts
  the elevated program, which is given the shim's environment without the variable, so that its own
  `init_helpers` does not play the shim again. The proxy's arguments and
  exit codes (a failed step's cause among them: the step and its Win32 error, in the code itself, so
  that no pipe is read) are the only thing the caller's side and the proxy's own sequence share. The
  caller names the target by identity, so a reused pid is never sent an event, and cosca starts a copy
  of the host as the proxy only when the host has called `init_helpers`: on Windows, a stop that would
  start this program as the proxy (the child is outside the caller's console, cosca created it and read
  its identity, and the command's proxy is the default `CtrlProxy::HostExecutable`) panics in a host
  that has not, as its first act, because a missing call is a bug of the program. The Unix elevation shim is
  the role `elevation-shim`. No launch of cosca starts it yet. The tools that will start it reset the
  environment, so each is to get the variable in a form it delivers or refuses (`Backend`'s doc has the
  forms and what each policy must allow).

## Boundaries still to draw

Each one gets the same treatment before any code:

- a map of what exists;
- the problem, stated in terms of the code;
- an interface;
- real call sites rewritten against it;
- the pieces it replaces.

In order:

1. **Processes:** the stack above, in place for the sync `Child`: it reaches its process through one
   `OwnedChild` over a per-OS `OsChild`, and the holder's waits for the root process (its `try_reap`
   loop and `exited_by`) run through `drive::run`. A waiter that is not the holder blocks on the
   handle's `Condvar`, and the waits for the tree to drain (`wait_tree`, the graceful drains) in
   `DrainEdge::wait`.
   [#839](https://github.com/bindreams/cosca/issues/839) records the owner decisions and the PR
   plan. What is still the old shape, and which step takes it:
   - Spawn: each spawn builds one `OwnedChild` where its handle first exists, and every later
     read, kill and reap of the child goes through it, the identity check
     (`resolve_identity`) and the cgroup placement probe's child included. Linux: in
     `fork_spawn`, over the pidfd the clone gave it, for every arm. macOS:
     from the unique id the child sends, once the wait for the channel's move has ended
     (`fork_spawn/macos.rs`). Windows: right after the
     process is created, a UAC launch right after `ShellExecuteEx` returns. One look
     is by number alone, through `exit_only::Target`, before the unique id is known: that of the macOS
     spawn's wait for the move (`ArmedChild::look`, on the
     watches the box then takes over), which also asks whether this process forked the live process that
     has the pid (`Kernel::live_parent_id`), never who holds it. `OwnedChild::tear_down`
     is the one kill-then-settle policy, split at its one wait (`begin_tear_down` returns the
     teardown's end or a pending wait, which `settle` blocks on and `settle_async` awaits), and
     `Child::drop` uses it. The async spawn is the sync spawn, run whole on tokio's blocking pool,
     told the async `SpawnPolicy` (the warn threshold of its waits, and what an `Unreaped` it
     hands back does when dropped). On
     Linux the teardown also ends every spawn failure (`fork_spawn`'s `conclude`, and the
     identity and attach arms, `held_teardown.rs`), while a cgroup leaf a failed spawn drops
     takes its verdict without a child (`CgroupLeaf::abandon_without_child`: killed through if
     the child's recorded report says it entered, then removed). The report is a record the child
     wrote on the spawn core's status channel, which `fork_spawn` reads and records on the leaf. On
     macOS the identity and attach arms tear down through `held_teardown` as Linux's do (a refused
     kill, or a front still running, comes back as an `Unreaped`), and so does every failure of a
     macOS child in its box (`fork_spawn`'s `not_started` and `may_have_started`). One that
     may have started its program first has its tree killed, unless it is a group's or session's root
     with no marker, and what was killed is waited for once the child is reaped; the same goes for a
     child that fails its identity check (`fork_spawn`'s `swept_and_torn_down` for both).
     `Prepared::tree_to_kill` chooses that tree: the marker's holders if there is a marker, else a walk
     from the child's unique id for a tree walk's root. The child is the root of both, and is sent one
     kill in all: what that kill did to it (`SweptChild`) decides whether it is only reaped, looked at once
     and handed back if it still runs, or killed through its box. A front has no marker and is sent nothing.
     On Windows `held_teardown::tear_down_failed_spawn`
     ends every failure of the `CreateProcessW` spawn after its identity read; a refused kill comes back
     in the spawn's failure as an `Unreaped`, and so does a UAC child whose pid cannot be read (ended by the same
     teardown and waited for: a `Child` has a pid). An identity read the OS refuses fails a spawn,
     a UAC launch's included, only if its containment needs the identity; otherwise the child is kept
     with none, and `id()` is `None`. A Windows spawn reads the identity of the handle
     its box holds, through the one `resolve_identity` and `Kernel::creation_token` (the UAC launch
     too, which a by-pid open could not read, as an elevated child's can be refused); that read
     finds the child or cannot say, so no Windows spawn fails on it. For a
     teardown over a handle, the handle's constructor decides what a kill may be refused for
     (`OsChild::kill_refusal`) and whether a wait may fail (`OsChild::wait_may_fail`). On Linux and
     macOS a kill may be refused for any reason (`KillRefusal::Any`) and a wait may fail; on Windows a
     handle with `PROCESS_TERMINATE` is never refused a kill, and a wait on a child's handle does not
     fail. Which rights a handle has is read from the handle, whoever opened it (`handle_rights`).
     Together they make the `Expect` that `assert_contract` asserts of each teardown. No spawn starts a
     background reaping thread.
     `Settlement` is the one
     classification of what a wait or look answered (the fate, and a clause for every answer: a
     child left uncollected has only a warn, so no clause of one can be built at another level);
     the teardowns and
     `Unreaped` all ask it. A teardown logs nothing above `debug`: it answers `Remains` (the fate, the
     failures, a `detail` of what those two do not say, and the one-line `report`). A call that returns an error
     puts the first three there; whoever drops the answer (a `Drop`, a call whose future was dropped, a
     not-started error, which has no place for them) warns of the report. Two warns of a failed call remain
     beside its error: the macOS fd marker's sweep warns of each process it could not read or signal,
     and a cgroup leaf warns when it is left behind, or when a kill that its own drop made is refused.
     A teardown that cannot end a child, a
     refused kill or a running elevation front, hands it back as `Unreaped`, in
     `Error::MayHaveStarted`: the Linux and macOS spawns do; the
     `Command::{status, output, read}` do through `Child::tear_down_or_hand_back` (awaited, for the
     async ones), as does a failed password write (`finish_elevated`). The Windows
     `kill_on_drop(false)` disarm refusal (`Child::commit`) and `SuspendedChild::resume`
     run it too, and hand a child back only when the job's kill ended it but the wait for its exit
     failed.
   - macOS children with no box are stated limits.
     - One whose unique id never reached this process is left: neither signalled nor waited on by
       pid, so it is not collected. A child sends its id before anything else, so it does not arrive
       when the child's `proc_pidinfo` is refused (after this process's own read, before the fork,
       was granted), when the child is killed before that send or the send fails, or when this
       process cannot read the gate, or look at the child's exit, before it has the id.
     - A child with no id that may have started, and is a contained root with an fd marker, has the
       marker's holders swept and waited for, the child among them when it held the marker. Its fate
       is `Killed` only if the sweep's kill and wait succeeded with the child among the holders;
       otherwise it is `Running { id: None }`.
   - Under `MacosChild` ([#877](https://github.com/bindreams/cosca/issues/877), the macOS
     kernel-view slice): macOS's `Kernel` is threaded through the spawn: the box and the fd
     marker's sweeps ask the kernel the spawn started with.
     Tests state `FakeKernel` rows, a whole spawn's too (`spawn_with` over
     `FakeKernel::over(&HostKernel)`; a row about a pid no test knows before the spawn is stated
     from a spawn hook, `FakeKernel::state_*`). No test hook answers a read in the kernel's place.
     The Linux peek and consume are `Kernel::peek`/`consume` (see their docs). `HostKernel`'s own
     `sysctl` read states no row, so what a sysctl result means (`ESRCH`, `EPERM`/`EACCES` quiet;
     any other errno or a record of another size a `contract_violation`) is the pure
     `kinfo::classify`, tested directly. No Windows test forces a peek. A registration (an exit
     watch's, a reap waiter's) is a `subscribe` row: refused with `ESRCH`, or made and never
     firing.
2. **Elevation backends:** a black box that says what the tracked process is (the program, or a
   wrapper that outlives it) and what may be signalled. `Child` asks it; it stops knowing sudo,
   doas or osascript.
3. **Containment mechanisms:** a `Child` holds a `Tree`: none, delegated, or contained by one
   `Mechanism` (a cgroup leaf, a Job Object, a process group, an fd marker, a tree walk), which a
   caller drives through the `Contains` trait (send a kill or a terminate, its drain edge, disarm,
   would a kill reach a pid, did it reach the child, release) and never asks which it is: no code
   in `Tree` or the drop teardown asks which mechanism it holds. The members a walk
   left stay in the settlement (`TreeKilled`, one lock), which asks the mechanism for the ones the
   call's own kill did not handle (`Contains::kill_left`: a walk kills them by identity, every other
   mechanism hands the result back). It also keeps, for each running graceful shutdown, the list its
   sweep may stand on. The cgroup leaf's awaitable steps go through `Contains::awaitable_release`
   from both the Linux awaited drop teardown (`Tree::await_release_steps`) and `Release::wait_async`;
   every mechanism answers it and only the leaf has steps. A mechanism's `Contains::kill` returns a `TreeKill`: its
   outcome with the members its own walk tried (`KillReport`, which the settlement takes whole, so it tries
   none of them again), and the identities of the members it reached, which `kill_tree` re-opens by identity, one
   at a time, to wait for each (then the root through its owner's handle, then the tree's own drain
   edge, where its kill landed on one). The member wait tells whether each process the kill reached has been
   reported exited; the edge, whether anything is left in the tree, a process forked after the listing included. A
   `kill_tree` of a tree already killed answers for what the kills left (`KillRemainder`, which the tree owns
   and each wait borrows), and for the edge where it proves the tree empty. The record holds the members reached
   that no wait has seen exit, those a cgroup leaf could not place after its kill, what no later call can look
   for, and whether the root could not be placed. `Tree::kill` and `Tree::kill_unsettled` record each kill
   before they hand it out, so before its settlement, which adds the members it kills again. No send reads the
   record. The mechanism places what is left to place, once in each call that waits
   (`Contains::place`), before the wait; the wait places nothing. A kill's own call takes what it finds outside the
   leaf to have left before the kill. A later call cannot, so there only an exit settles it.
   A member the kill identified whose later open shows only that some process holds its pid
   (`OpenFailure::HolderHidden`) is left to such an edge: a drain settles it, and without one the refusal
   is in the answer. The async `kill_tree`s and the async `graceful_shutdown_tree`
   escalations await the same wait (`KillWait::wait_async`, which shares everything but the awaited calls
   with `wait`). The send-only callers (the drop, `send_kill_tree`, sync or async) call
   `Contains::send_kill`, which returns the outcome alone: the same kill, and for a cgroup leaf and a
   Job Object no listing of the members before it. `Tree`'s only matches on the kind of mechanism are its
   `_for_test` accessors. A release ends only what a mechanism owns (the cgroup leaf, which its
   `Release` takes, and the fd marker's read end, which the release closes); any other mechanism is given back and stays in
   the tree, so a walk's settlement after a release still has its identities. A released tree is
   sent nothing and has no drain edge, whichever mechanism stays. The `debug_assert` on a front the kill rule leaves
   to its cgroup (`Child::kill`) states a contract there, not a branch. The per-OS async drivers of the drain waits live in the drain edge
   (`containment/drain_edge.rs`), beside `DrainEdge::wait_async`, which calls them; they use the
   async waits' primitives in `tokio/wait.rs` (the clock, the armed deadline, the readiness loop).
4. **The `Child` core:** the sync and async `Child` are one policy and two drivers: the async
   `Child` holds the sync one and only drives its waits (`wait_async`, `settle_async`).
   The four stop calls (`terminate`, `graceful_shutdown` and the two tree calls) are each one `async fn`
   over a `Waits` trait (`child/graceful/shutdown.rs`): the sync `Child` runs them with blocking waits
   through `run_ready` (one poll, a panic on `Pending`), and the async `Child` awaits them. `Waits`
   extends `StopWaits` (`stop/waits.rs`), the waits a stop action makes: `BlockingDriver` blocks,
   `tokio::stop::AsyncDriver` awaits.
5. **Spawn:** produces an `OsChild`, its pipes, its containment and its elevation, for both halves.
   The one fork that execs is `child::spawn::fork_exec` ([#383](https://github.com/bindreams/cosca/issues/383)
   S2): a clone kind (Linux: a raw clone, vfork without `CLONE_VM` or plain; macOS: plain, by
   libc's `fork`), the env block built in the parent, the caller's async-signal-safe steps, and a
   status channel of errno, ready and report records read without blocking.
   `child::spawn::fork_spawn` starts a spawn on it. On Linux every spawn does: the ordinary one with
   the vfork kind, its outcome the core's records alone, and the held one with the plain kind. The
   elevation shim, Linux only, uses the core too. On macOS every spawn runs on it.
   The child's first step reads the child's unique id and sends it over a socket pair made
   before the fork, then moves the status channel onto a pipe of the child's own and sends the new
   read end the same way (`child::spawn::moved_channel`). The parent waits for that message or the child's exit, then
   for the moved channel's end. After its ready record the child makes its exec: an `execve`, or for a
   start-suspended program `posix_spawn(POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED)`. Program
   lookup is the public `cosca::lookup`: `lookup::posix` and `lookup::windows` each hold their host's
   rules, read paths through the `cosca-path` crate, the one path grammar, and share one walk over the
   candidates (`first_file`). Every unix spawn reads its program's name in `Invocation::find`, by the kind
   the public `lookup::classify` gives. A bare name is found in the parent with the public `lookup::find`
   (the child's `PATH` only, the first file that exists, an entry that cannot be examined handled by the
   command's `Command::on_lookup_error`), and the child gets the file found. A name with a `/` goes to the
   child as written, and nothing looks it up: the child's `chdir` and exec give the error. A
   spawn checks what its caller wrote once, at its entry and before anything is opened or searched
   (`child::spawn::ensure_env_deliverable`): the environment calls and, on Unix (`ensure_deliverable`), a NUL in every field, named as the
   caller named it. On Unix one reading of the command (`Invocation::of`) says which word is the program and which
   position an argument has, for that check and for the launch. `find` checks the entries of the `Env` it is handed, the public environment type, which also says what a read, a set and a removal of a
   duplicated name do. Elevation's detection
   of its front (`sudo`, `doas`, `pkexec`) on this process's `PATH` calls `lookup::find` too: a miss
   is an absent front, and an entry that
   cannot be examined is kept as the cause of the `BackendUnavailable` for a front the plan picks, or
   for a request it leaves open (the table in `Backend::Auto`'s doc). The
   core's child execs only the one path it is given, with no `/bin/sh` retry of `ENOEXEC` (a file
   removed after the search fails with `ENOENT`). A Windows
   spawn reads this process's environment once, before its routes split, and completes
   `current_dir` in the child's (`windows_raw::SpawnEnv`); both routes, `CreateProcessW` and the
   elevated launch, run the child there. On every platform the child's environment is that reading,
   an `Env`, with the command's calls and the nesting marker applied by `child::spawn::child_env`.
   Every Windows child that is not launched through UAC is started by one `CreateProcessW` call
   (`windows_raw::spawn_raw`), whichever setter names its program. That spawn finds its program by
   `lookup::windows::find_in`, handed the child's environment, and completes a `raw_executable()`
   program by `lookup::windows::exact_in`, both against that directory. It hands Win32 the program by
   `lookup::windows::api_string`, refuses a batch file by that string (`batch_gate`), and hands over the
   directory too when `current_dir` is set or the program was
   read against it; otherwise the child inherits this process's.
   A drive's `=X:` and the directory a relative program is read against are the child's in both.
