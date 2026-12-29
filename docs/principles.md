# Design principles

The rules every cosca change follows. Known places where `main` doesn't follow them yet are tracked
as issues labelled
[`tech-debt`](https://github.com/bindreams/cosca/issues?q=is%3Aissue+is%3Aopen+label%3Atech-debt),
grouped by module.

## 1. No unowned state

cosca is a library, not a service. It holds no process-lifetime background threads, pools, static
queues or retries carried across calls. A helper, even a thread, is allowed only if a handle the
caller holds owns it and that handle's `Drop` tears it down deterministically.

The same goes for log deduplication. Every event is logged at its natural level each time it
happens; rate-limiting belongs to the application's log handler.

**Why:** state no caller owns cannot be released by any caller, and does its work at moments none of
them chose.

**Applies to:** anything that happens later, such as reaps, drain waits, `rmdir`, watchers, retries.
The cgroup leaf's drain pump ([`watcher.rs`](../src/containment/cgroup/watcher.rs)) is the compliant
shape: the first wait that blocks starts it, and the leaf's `Drop` stops and joins it.

## 2. Never block a tokio runtime thread

cosca's async methods, and the sync methods of its async types, never block the runtime thread they
run on: no wait for a process exit or a cgroup drain, and no sweep of unbounded length. Work that
must wait is an `async fn`. Sync code may block, as sync Rust normally does.

The armed async `Drop` is an exception: it blocks until what it killed is reaped and drained
(principle 3). A destructor cannot await. So are the places a destructor runs inside an `async fn`:
a run-to-completion teardown (`status`, `output`, `read` failing after the spawn) awaits its
root's reap and its leaf's drain, and dropped mid-wait it finishes as the `Drop` does. A leaf
whose drain cannot be watched (the reactor refuses the registration, or the handle reports an
error) is left to the leaf's `Drop`, which waits for it in place instead of giving up a leaf that
is ours. Both warn past 1 s, as principle 3 says.
So is the drop of a future that starts a child on the caller's pseudoconsole (Windows): the caller may
close the pseudoconsole once the future is gone. The drop takes back a start that has not begun, and
otherwise blocks until the start has ended, which waits for no exit but that of a child a failed start
killed. It warns past 1 s too (`withdrawable` in [`windows.rs`](../src/tokio/spawn/windows.rs)).
So is the console-event proxy's `tokio::Child` inside `terminate` and `graceful_shutdown*` (Windows):
when the wait for it fails, the call's timeout (`terminate_timeout`, `graceful_shutdown_timeout`) runs out,
or the call's future is dropped while it holds the proxy, its armed drop kills it and blocks until it is
reaped, which the timeout does not bound.

The async `spawn` and `spawn_suspended` are `async fn`s that run the whole sync spawn on tokio's
blocking pool: the elevation setup, the wait for `exec`, and a failed spawn's teardown all wait
there, on a pool thread, not on a runtime thread. Except for a start on a pseudoconsole (above),
the spawn is not cancelled by dropping its future: it runs to its end on the pool. A child that exists
is dropped there, also one made before the future was dropped. The one hop (`Hop::run` in [`wait.rs`](../src/tokio/wait.rs)) hands
its value over a channel: a future dropped inside a running runtime gives a finished value to the
pool, and one dropped outside a runtime, or once the runtime's shutdown began, drops it on the
dropping thread. Exactly these of the failed spawn's blocking waits for
something it killed warn once past 1 s, as the drop's does, each naming what it waits for:

- the wait for the root, once the spawn has a child handle;
- on macOS, the wait for the killed holders of the fd marker of a child with no unique id, the child
  among them when it held the marker, and for the killed tree (the marker's holders, or the
  descendants of a tree walk's root with no marker) of a child whose start failed after its program
  may have started, and of a child that failed its identity check, once the child itself is reaped
  (`wait_for_killed_members` in [`spawn.rs`](../src/child/spawn.rs)): a member slow to finish exiting
  holds it;
- on Linux, the wait for a child it killed that its status channel showed never ran the program
  ([`conclude`](../src/child/spawn/fork_spawn/linux.rs)), after `spawn_lock` is released;
- on Linux, the wait for an elevation front its leaf's kill ended, in the teardown after the handle
  exists (`tear_down_held` in [`held_teardown.rs`](../src/child/spawn/held_teardown.rs));
- on Linux, the wait for a cgroup leaf's drain, in the leaf's `Drop` and in the leaf's abandonment
  (`abandon_without_child` in [`leaf.rs`](../src/containment/cgroup/leaf.rs)).

Each runs through [`wait_warning`](../src/wait/teardown_warn.rs), as the armed drop's reap and
drain do on Unix: it takes the wait as an argument and warns before it if what it waits for has not
ended within the threshold.

The child an elevated spawn asks `pkexec` its version with is spawned under the same policy. If that
spawn fails, its waits are those above; if the child's output cannot be read, its armed drop waits, and
warns, as principle 3 says. One that cannot be killed is given up, as a dropped `Unreaped` of a tokio
call is.

What the spawn waits for on the pool is bounded by the child's own progress. An ordinary Linux
spawn's clone completes at the child's `exec` or exit (the kernel holds the parent until then), so a
child stopped by `SIGSTOP`, or stuck in D state, between the clone and `exec` holds the pool thread.
Cosca's placement report is a record on the status channel the spawn reads when the clone returns: it
waits for nothing. A Linux held spawn's clone does not wait for `exec`: the spawn waits instead for the
child to reach its hold ([`await_move`](../src/child/spawn/moved_channel.rs)), bounded by the
child's progress through its steps as the clone is, after `spawn_lock` is released, and reads the
placement report once the child is held. A macOS spawn's `fork` does not wait for the child either.
After `spawn_lock` is released, the spawn waits for the child to move its status channel or exit
(`await_move`), then for the moved channel's end, which the child's exec or exit closes
([`ExecWait`](../src/child/spawn/moved_channel/exec_wait.rs)). A start-suspended spawn then waits to
see the child stopped ([`await_frozen`](../src/child/suspended/macos.rs)). The child's progress
bounds each. For a child killed before its move while another process holds a copy of the status
channel, only the exit ends the first wait: a child past its exit ends it, whoever holds the child,
a live tracer included. That wait has one accepted residual: if something else in this program reaps
the child before the wait's watch is registered, and another child of this process takes its pid, or
any process does while a sandbox refuses the read that tells them apart, the wait lasts until that
process exits or the channel ends. It holds up only its own spawn.

The pool holds bounded work only: no exit wait of cosca's own occupies it, because a wait for a child
that exits only after another wait returned would queue behind it for ever on a pool of any size.
A public async call that waits asks for what it needs of the runtime at its entry, before its first look,
signal or kill and before its program starts (`require_drivers` in [`wait.rs`](../src/tokio/wait.rs)), so
a wrong runtime fails every such call before it does anything. On Unix that is the IO and the time driver.
On Windows it is a runtime for a call that watches a Job drain, also for one look, or whose stop can start
the console-event proxy, and nothing for the wait for an exit or for the child's pipes (`output`, `read`,
`communicate` and `communicate_timeout`), which are waited on through the OS. A call given a zero duration
that makes no other wait looks once and starts no proxy, so it needs no driver, and no runtime but for
that drain look. Outside any runtime a call that spawns answers with its spawn's typed error, and any
other that needs a driver or the runtime panics as tokio does.

Unix registers the wait with the reactor. Windows registers the wait with the OS's wait pool
(`RegisterWaitForSingleObject`, as tokio's own child wait does, in
[`registered_wait.rs`](../src/os_process/windows/registered_wait.rs)): one registration per
process handle, one per handle of a job's drain round (at most 63) and, once the list is empty, one
at a time per member a system snapshot names (the snapshot runs on the blocking pool), so no
handle outlives its own wait ([`job_wait_tree_drained`](../src/containment/drain_edge.rs)); the
limit of that wait is stated at `Child::wait_tree`. The deadline is the registration's
own timeout, on the real clock, so a Windows wait needs neither tokio's time driver nor its clock (a
paused clock does not advance it); a timeout the OS counts short registers again for the time that
is left. A wait owns a duplicate of the handle it waits on, so forgetting it leaks a registration but
frees nothing the OS can still reach. A dropped wait unregisters, blocking until a callback that is
running has returned.

[`SuspendedChild::resume`](../src/tokio/child/suspended.rs) is an `async fn` on the same terms. On
the calling thread it does bounded work that waits for no process exit: on Windows it resumes the
child's initial thread through the handle the start returned, and asks the job to disarm
for `kill_on_drop` the same way; on macOS it sends one `SIGCONT`. On Linux it sends the release and
then waits for the child's `execve`, which the child's progress bounds as it bounds the spawn's wait:
inside a runtime through the reactor, without blocking a runtime thread, and outside one on the
calling thread. So a resume that needs no teardown needs no runtime. Only a teardown of the child
(after a failed resume or a refused disarm) runs on the pool, as the spawn's does. With no
runtime a refused disarm is torn down on the calling thread, as the child's drop would be, and
reports the teardown's real fate. Otherwise, with no runtime or when the runtime is shutting down and
cancels the hop, the teardown does not run: its closure is dropped, and the child it held is dropped
as its handle's drop does (a refused disarm's child is still armed, so the drop kills it). Only a
`spawn_blocking` call made after the shutdown began drops the closure on the calling thread; a task
already queued is dropped by the pool's shutdown, on a pool or shutdown thread. The error says so,
and its fate is `Unknown`, since nothing reports what the drop did.

**Why:** a blocked worker stops every task scheduled on it, and on a `current_thread` runtime it
stops the runtime. tokio itself panics rather than block when a `Runtime` is dropped in async
context ([tokio shutdown.rs]).

**Applies to:** every spawn, control and teardown path under [`src/tokio/`](../src/tokio/).

## 3. A `Drop` waits only for what a landed kill bounds

With `kill_on_drop` set, a `Drop` makes one kill: the contained tree's, which the containment
mechanism owns whole, root included, or an uncontained root's through its handle. It then blocks
until the root's exit shows through its handle and is collected, and a cgroup leaf has drained and
been removed. A root that left its tree is outside that kill: the drop looks at it once, and warns
with its pid if it still runs. The async `Child` holds the sync one, so its `Drop` is the sync `Drop`.
The collect is the root handle's own reap (principle 4): its exit is observed first, with a
`waitid(.., WNOWAIT)` that consumes nothing, and the one consuming `waitid` is the end of the
handle's `OwnedChild`, armed or not, which never blocks. It waits in place on the dropping thread,
on every runtime, never in `block_in_place`: tokio panics in it inside a `LocalSet`, even on a
multi-thread runtime, and offers no way to ask first. Once the wait passes 1 s, the drop logs one
`warn` naming the root's pid, and keeps waiting. The 1 s is for that message only: no wait ends on
it. Failed async spawns wait the same way, with the warns principle 2 lists.

The kills bound the wait, except for a process stuck in uninterruptible I/O (D state) or a root
whose zombie a foreign tracer holds; either holds the dropping thread, which may be a tokio worker.
`kill()` then `wait().await`, plus `wait_tree().await` for a tree, before the drop is the path that
never blocks: the drop then finds nothing to wait for.

The wait is bounded by a kill that landed, not by who sent it. A disarmed drop (`detach()`,
`kill_on_drop(false)`) kills nothing, but if a `kill_tree()` or `send_kill_tree()` on the handle
returned `Ok`, its `cgroup.kill` landed, and the drop waits for that leaf's drain, warning past 1 s,
before it removes the leaf ([#194]). `kill_tree()` waits for the drain itself, sync, and async as an
`async fn` that awaits it, so its drop finds the leaf drained; `send_kill_tree()`, sync or async,
leaves the wait to the drop, which blocks the dropping thread: await `wait_tree()` first. So does an
async `kill_tree()` future dropped after its kill was sent: the members stay killed, and only the
wait stops.

A drop with no landed kill does bounded work only: disarmed and never killed, or armed with a kill
that failed, could not be sent or did not reach the root, so the root may still run. It may send a bounded number of
signals and write `cgroup.kill`, one bounded file write, and never waits for a process exit or a
cgroup drain. On Linux 6.9+ the signals include the signal-0 send through the root's pidfd that
decides whether a reaped root's process group is killed (principle 4). A leaf it leaves undrained
stays behind, logged as principle 7 says.
A leaf whose `cgroup.kill` fails, and on which no earlier kill landed, is given up the same way,
though the drop still reaps a root its kill reached.
Bounded work is work that terminates, not work of a fixed size (owner, 2026-10-05, on the walk of a
cgroup leaf's sub-cgroups, #595). `members()` is one pass over the host's process table on Linux and
one `proc_listpids(PROC_PGRP_ONLY)` listing of the group, and a read of each pid it names, on
macOS; a tree walk reads one snapshot; the fd marker's sweep ends at a pass that found nothing, or
at a count of new identities that stops falling ([`after_pass`](../src/containment/sweep_passes.rs)).
A count that must fall cannot do so forever, so all three are bounded, and the same reading holds for
principle 2's "sweep of unbounded length".
The sweep's one stated limit: it cannot tell a long finite fork chain from an endless one, so some
finite trees stop early. The processes forked during the last pass may then be left running, and the
error says so. A wait on an external event (an exit, a drain, a human) is not bounded work and stays
forbidden where principle 2 forbids it.

A teardown writes `cgroup.kill` once, and a failed write is final for it. A second write follows
only a failed one, which leaves the tree not killed: a later tree kill writes again. The one
exception is an armed drop whose tree kill is refused for an elevation front: it leaves the leaf to
its own teardown, which keeps the earlier failed answer and writes nothing. A root a drop gives up is
still the handle's unreaped child: a zombie once it exits, since cosca starts no reaper
(principle 1).

A disarmed drop (`detach()`, `kill_on_drop(false)`, a `Command::status`, `output` or `read` of such a
command) reaps the root the same way: that consume never blocks, and a root that still runs is
left. On Linux (the pidfd names the child exactly) it reaps a root that has exited whether or not a
`wait` saw it. On macOS the consume is by the root's number, a check and not a pin, so the handle
consumes only the exit its own `wait` saw. An armed drop's teardown waits for the root, so it
consumes a root that had exited unwaited too; a disarmed drop leaves a root whose exit its handle's
`wait` never saw as it was before the handle consumed anything.

On evidence of a foreign reap at drop time, armed or not (`detach()` and `kill_on_drop(false)`
included), the drop neither signals nor waits for the root by its number, and logs what it skipped
as principle 7 says (principle 5).

On Windows the `Drop` terminates the tree, or the root of an uncontained child, then waits for a root
the kill reached. Where a job's kill fails, the job's close ends the child: the `Drop`, and the
teardown after a failed run, a failed resume or a refused disarm, count it killed, wait for nothing
and hand no child back.

An [`Unreaped`](../src/child/owned/unreaped.rs) a tokio call hands back does not block when it is
dropped: it sends no kill, looks once without waiting, reaps the child if it exited, and logs one
line naming its pid. A child it did not reap is given up (a zombie once it exits). An `Unreaped`
from a sync call waits, as the `Drop` does.

**Why:** a kill that landed makes the wait as bounded as the kernel makes it, whether the drop or an
earlier `kill_tree()` or `send_kill_tree()` sent it, and a drop that returns early leaks the zombie and the cgroup leaf.
A kill that failed bounds nothing, so that drop stays bounded.
Global reapers (`waitpid(-1)`, a subreaper) belong to programs that own the whole process, such as
tini and the containerd shim. Embeddable libraries decline the role: sd-event avoids
`waitid(P_ALL)` ([sd-event.c]), and runc's Go `libcontainer` requires its embedder to supply the
reaper for containers without their own PID namespace ([runc CHANGELOG]).

**Applies to:** `Drop` of [`cosca::tokio::Child`](../src/tokio/child.rs) and everything it owns,
which includes an unresumed [`cosca::tokio::SuspendedChild`](../src/tokio/child/suspended.rs): its
drop is its `Child`'s. The sync [`Child`](../src/child.rs) kills and reaps in its `Drop` by the
same policy, and blocking there is allowed.

## 4. Don't act on a bare PID after it may be reused

On Unix cosca can rely on a PID only while its process is an unreaped child (a zombie at worst); on
Windows, only while a handle to the process is open. Signal and wait through a handle that names the
process:

- on Linux, a `pidfd` opened while the child is provably ours, or the child's own pidfd from before
  `exec`;
- a cgroup, since `cgroup.kill` names no PID;
- on macOS, the audit token of a `Process` opened from a `ProcessId` and of a spawned child: the pid
  with its `p_idversion`, which `proc_signal_with_audittoken` checks in the kernel. A process that
  took a reused pid gets no signal. The version is read right before each send (an `exec` is a
  retry), so only the 2^32 wrap of `p_idversion` is left. A child's kill, sync or async, is exact
  this way, and a child that has exited and is not reaped is signalled as delivered, as on Linux;
  only a process-group kill stays inexact;
- on Windows, a process handle or Job Object.

On Linux cosca requires a pidfd for every child it spawns, and itself never reaps by pid. Every
Linux spawn goes through the spawn core (`child::spawn::fork_exec`), which takes the pidfd from
`clone(CLONE_PIDFD)` itself, and answers `Error::Unsupported` when that clone is refused (`ENOSYS` or
`EPERM`, a seccomp profile that blocks it). On a kernel before 5.2 (below the 5.6 floor) the legacy
`clone` ignores `CLONE_PIDFD` and makes a child with no pidfd: the spawn is the same `Unsupported`
(`ENOSYS`), and the child goes on to run the program, unsupervised and never reaped. macOS has no
pidfd, so it reaps by pid,
only while the process is an unreaped child. A macOS `Drop` that cannot confirm its child is ours
leaks the child with a `warn` naming the pid; it never reaps on a guess.

Where a group ID must be used (process-group or fd-marker containment), keep the root an unreaped
zombie until the group kill is done. The handle does: `wait` observes the exit and consumes nothing,
and the zombie is consumed when the handle drops, so a tree call after `wait` names the group by a
number the zombie still pins, on every platform. (A tree walk names no tree by the root's number, and
walks nothing from an exited root, zombie or reaped.) On Linux 6.9+ the root's pidfd names its group
exactly, whoever reaped the root: the group is signalled through it (`PIDFD_SIGNAL_PROCESS_GROUP`), and a signal-0
send through it shows whether the group still has a member; while it has one, its number cannot be
reissued. So a tree call, a drop and a failed spawn's cleanup (a spawn that fails at its identity
read, an elevated spawn that cannot finish, an abandoned spawn whose cgroup leaf did not take its
root) still kill the group of a reaped root while it has a member, whoever reaped the root, and
send nothing once it has none; that signal-0 send is also the check before each send by the
group's number. No answer about the flag is kept: each group send is the compound, a send through
the pidfd and, where that is answered `EINVAL` (a kernel below 6.9 answers so, and so does a filter
on the sending thread), the same signal by the number with its check. The next send asks the pidfd
again, whatever an earlier send of the call or another thread has seen. Any other answer of the
pidfd send is that send's answer: a failed group send or signal-0 probe through the pidfd is never
retried by the number. A signal-0
probe that fails (the kernel answers `EPERM` for a group whose every member is another user's) says
nothing of the group, so the root's state answers that check, as below 6.9. Below 6.9 each
path keeps its own rule. A tree call, a drop
and the cleanup of an elevated spawn that cannot finish send by the group's number, checked against
the root's state, and send nothing once that check fails. The
cleanup of an abandoned spawn and that of a spawn that fails at its identity read send the group
nothing, whatever the root's state, and the errors of both say that members of the root's process
group may be left running. On macOS, which has no exact kill of a group, the error of a group root
whose spawn fails at its identity read says the same; if the root is contained with an fd
marker, the marker's holders are killed first, by their own identities. A tree walk's root with no
marker has its descendants killed first instead, by a walk from the unique id the child reported.
On Linux a member's identity is told through a pidfd on every kernel (its inode on 6.9+), so a
member whose own `pidfd_open` fails (`EMFILE`) is not signalled: it is reported unassessable, and the
other members are signalled. Where `pidfd_open` is refused, the group cannot be listed. A member
whose `stat` `/proc` refuses (`hidepid=1`, for another user's processes, or this user's non-dumpable
ones) is signalled through its pidfd too. Below 6.9, where the
`stat` holds its identity, the pidfd is opened by its number and the group is asked after the open;
the wait of the same call opens it again by its number, asks for its group and, unless the process has
exited, then checks the root.
From 6.9 a member whose pidfd's inode cannot be read is waited for the same way.
The number is not kept past that call: until a call has seen the member exit, a later waiting kill
kills the group again. Below 6.9 and on macOS a reaper elsewhere in the process can reap the root
between the check and a send by its number, which then reaches whoever holds it: a standing property
of process-group and fd-marker containment. A program with such a reaper should use cgroup
containment.

Where a check of a PID cannot be made atomic with its use, keep the window as small as it can be:
check and use are two back-to-back actions. Every send by number has its own check right before it,
never one check for several sends (a `killpg`, its resends, a walk), and no field or variable holds
a checked PID for later use. Signal 0 alone may go to a number whose check failed: it delivers
nothing, and only its `ESRCH` is then an answer.

The async `Child` reaps through the same handle as the sync one: its wait looks through the root's
handle, and a look that finds nothing to collect, as for a zombie a foreign tracer holds, waits for
the handle's next event (on macOS, or for a tracer's event or a re-check timer) and looks again.

**Why:** once the process is reaped its number can belong to anyone, and a signal sent to it hits an
unrelated process.

**Applies to:** every kill, signal and wait on a process.

## 5. A foreign reap is a handled case, not a contract violation

The application or another library may reap cosca's children (`SIGCHLD` set to `SIG_IGN`, or
`waitpid(-1)`), and init and supervisor programs must. cosca's own `wait` is not one: it leaves the
zombie to the handle's drop (principle 4). cosca detects a foreign reap where it can (`ECHILD`,
`ESRCH`), releases the child without signalling it, logs it as principle 7 says, and never
debug-asserts on it.

After a foreign reap:

- On Linux, cgroup plus pidfd stays exact; only the exit status is lost.
- On Linux 6.9+ a process-group kill, by a tree call, a drop or a failed spawn's cleanup, stays
  exact through the root's pidfd (principle 4). Below 6.9 and on macOS, process-group kills, and an
  fd marker's kills by the
  root's number (its group and its ppid walk), are unsafe. The marker's holders are named by the
  pipe they hold and are still killed exactly.
- macOS has no pidfd: a process-group kill is not exact after the reap. A child's kill, and a
  `Process` opened from a `ProcessId`, stay exact through the audit token (principle 4).

**Why:** a library cannot require the whole process to leave its children alone, and processes that
reap everything are legitimate hosts.

**Applies to:** every reap and every wait on a child.

## 6. Good defaults, with escape hatches for advanced users

Defaults are safe: a child is killed on drop, and `contain()` picks the strongest mechanism the host
offers by default, or fails the spawn before the program runs: it never falls back to a weaker one
(`ContainMode::Strongest`; on Windows a Job Object, always offered). A spawn under a contained root
that marks its descendants (`Nesting::Mark`) gets no container of its own: it is
`Containment::Delegated`, except a `ContainMode::Session` spawn on Unix, which is a root of its own.
The fallback is the opt-in,
`contain_with(ContainMode::BestEffort)`: the strongest that sets up, else the next one down, with
a `warn` for each fallback. Don't forbid what advanced users legitimately need; document exactly what
holds when they opt out.

**Why:** a library that refuses a legitimate use gets replaced by hand-rolled code with no
guarantees at all.

**Applies to:** the public API. Existing hatches include `kill_on_drop(false)`, `contain_with()`,
`nesting()`, `raw_executable()` and `creation_flags()` on [`Command`](../src/command.rs), and
`detach()` on [`Child`](../src/child.rs).

## 7. Assert contracts in debug; never assert on real OS outcomes

An outcome the OS can really produce, such as `EACCES` from a privilege drop, `ECHILD`, `ESRCH` or a
failed `cgroup.kill` write, is handled, not `debug_assert!`ed. A contract violation that is
genuinely unreachable is asserted in debug, not merely documented.

A failure is reported once, by whoever ends its journey: one that a call returns is in that call's
error, with the resource and the cause, and is not logged above `debug`; one that cosca drops (in a
`Drop`, on a thread of its own, in a call that answers without it, or beside an error that has no
place for it) is logged there, once, at the level its class has below. An error cosca hands to a caller's
closure is the closure's from then on. The call reports what the closure answers; an error the closure
kept to itself is logged at most at `debug`.

A future dropped before it answers returns nothing. A failure its call had met goes unsaid if it changes
nothing the caller is left with: a refused cooperative signal, a grace or a wait that failed. What the call
leaves behind against its documentation is logged once, at `warn`: a member whose kill failed, a tree left
frozen, a child its teardown could not end. So is the failure of work that runs on after the drop, such as a
spawn.

Handled outcomes are logged by class:

- A foreign reap, anywhere, logs at `debug`.
- A failed kill or signal that no returned error carries logs at least at `warn` and names the
  resource. A mechanism failure may log at `error`. The cooperative signal of a call dropped before it
  answered is the exception above.
- A refused kill of a child that is then known to have ended, or that another kill reached, changes
  nothing: `debug`.
- A drop that leaves behind something the caller did not ask to keep logs at least at `warn` and
  names it. A deliberate `detach()` or `kill_on_drop(false)` is not such a leftover.

**Why:** an assert on a reachable outcome panics debug builds on correct behaviour, while a
documented-only contract breaks silently when a future caller violates it.

**Applies to:** all code.

## 8. Synchronise on events, not time

No sleep-then-check, and a timeout's expiry is never taken as proof of a state. A timeout is allowed
only as a failure bound, whose expiry fails the test or reports an error, like a nextest
`terminate-after` ([`.config/nextest.toml`](../.config/nextest.toml)); library code sets none on
work cosca controls. A timeout a caller passes to cosca is the caller's policy: cosca honours it,
re-reads state at expiry and reports what it finds (`wait_timeout` returns `Ok(None)` (`Ok(false)`
on `Process`), `wait_tree_timeout` returns `MembersRemain`, `communicate_timeout` returns
`TimedOut` with what it moved, `graceful_shutdown`'s grace
escalates to a kill, `graceful_shutdown_tree_timeout` answers `TimedOut` naming what it did not see exit). A test fails its stated mutant by an assertion; the suite's `slow-timeout` is a
fire alarm, never the failure bound. A backoff that re-checks a deterministic condition, with no cap, is fine. No
arbitrary retry or loop caps. A test child kept alive is a held child, never a `sleep` or `ping`: use
`BLOCKER_ARGV` for a held child, the `held_*` constructors and `member_command` in
[`src/test_child.rs`](../src/test_child.rs), `ROOT_LEAVING_A_MEMBER` in
[`identity_group_tests.rs`](../src/child/spawn/identity_group_tests.rs), or on Windows
`spawn_restricted*` in [`windows_fixture.rs`](../src/identity/windows_fixture.rs). On Windows a held
child released by EOF must not exit with the code a kill gives (1): `BLOCKER_ARGV` there is
`more.com`, which exits 0 on EOF and 1 when terminated, so `assert_killed` tells a kill from a
release.

**Why:** a sleep is a bet that something has happened by then, and loses on a slow or loaded
machine.

**Applies to:** all code and tests.

## 9. Tests fail loudly and never silently skip

A test that can't establish its precondition fails with a message that names the precondition and
how to opt out explicitly. A test that mutates process-wide state (fds 0–2, rlimits, credentials,
signal dispositions) runs in its own re-exec'd process (`alone()` in
[`test_support.rs`](../src/containment/cgroup/test_support.rs), `run_fixture_with_cwd()` in
[`src/test_child.rs`](../src/test_child.rs)), and asserts that it does
through the process-per-test gate ([#201], [#210]), which checks the re-exec's argv shape, not just
an environment variable.

`#[ignore]` marks only a specific, temporary regression on `main`: the owner (a human) accepts the
known failure and disables that one test until it's fixed. Never for a group.

A test group whose environment support varies by host (root, cgroups, and the like) instead
declares its own `COSCA_TEST_<GROUP>` variable, on by default: any value but the literal `0` runs
the group. Only an explicit `COSCA_TEST_<GROUP>=0` disables it, reported as `ignored` with a
reason: the shape a `requires` predicate gives in [skuld](https://github.com/bindreams/skuld), the
test harness every target runs on. Without that explicit `0` the test runs for real and
fails on whatever an environment without support produces: a failed support check never turns into
a skip.

A group names an environment, not a mechanism. `CGROUP` means the unconfined cgroup lane: a
delegated cgroup with `unshare` permitted. A test whose verdict depends on the mechanism a contained
child got asks for that mechanism and asserts it. The ways to ask: `contain_without_cgroup` (a
session on Linux), an explicit `ContainMode::Session` or `ContainMode::TreeWalk`, the `cgroup`
fixture (`CgroupV2`), and `Container::Leafless` of the in-crate `identity_group_tests`
(`ProcessGroup`, `ContainMode::BestEffort` with the leaf made to fail, in-crate tests only). A kernel
feature the host has (`PIDFD_GROUP_SIGNAL`, `PIDFD_GET_INFO`) is environment; the mechanism is what a
contained child got. A test of what a failed setup gives asserts the error under `Strongest` and the
degrade under `BestEffort`; a test that needs the degrade asks for `BestEffort`, never relies on
`Strongest` falling back. The mechanism a request gets comes from `tests/common/contain_gives.rs`;
macOS promotes every contained request to `FdMarker`. A consent group that gates a risk (principle 10) names the risk.

`COSCA_TEST_UNPRIVILEGED` has no consent variable and no precondition: it holds the tests that
mean something only without privilege (`RLIMIT_NPROC` does not bind root). It is a `test_group!` row
joined with `#[fixture(unprivileged)] _group: &Group`, selected by `SKULD_LABELS=unprivileged`. Every
root step of CI selects its tests by label, so none runs it; a root run of the unfiltered suite sets
`COSCA_TEST_UNPRIVILEGED=0`.

**Why:** a skipped test reports the same pass as a working one, a gate that defaults to skip hides a
whole group nobody decided to disable, and a process-wide mutation corrupts whichever tests share
the process.

Any other test setting (a path, a knob, an internal marker) is `COSCA_TESTCFG_<NAME>`, except
`COSCA_TESTING_TEMP_ROOT`, the name the owner chose for the temp root; `cosca-path`'s
`COSCA_TEST_NON_ROOT` keeps the group shape. A test environment variable's name is one const, in the
file its setter and reader share.

**Applies to:** all tests.

## 10. System-affecting tests run in a sandbox

A test runs in a throwaway VM or container, on CI, or with the owner's consent, when either holds:

1. A destructive outcome is possible: some way the test can end could leave the machine harmed.
2. It does a visible operation on shared resources.

If neither holds, it runs normally on a developer's machine.

Every group this principle covers declares its own `COSCA_TEST_<GROUP>` (principle 9), even where
host support doesn't vary: `=0` says this host can't support or run the group, and its tests are
ignored. Consent is a separate gate, `COSCA_TEST_<GROUP>_CONSENT`, asked of every test of the group
that runs, and nothing else stands in for it. That includes a test of a disabled group run on request
(skuld's `--ignored` or `--include-ignored`). Only an
explicit `COSCA_TEST_<GROUP>_CONSENT=1` gives consent; any other value, unset included, fails the
test rather than running it. The check is a skuld fixture, and a missing consent is
a hard failure (a panic or an assertion), never a return. For example, a CI step that cannot run
the group sets `COSCA_TEST_ROOT=0`; a sandboxed lane sets `COSCA_TEST_ROOT=1` and
`COSCA_TEST_ROOT_CONSENT=1`. `COSCA_TEST_NAMESPACES` (tests that unshare mount and pid
namespaces) has a consent variable too. Both it and `COSCA_TEST_ROOT` (tests that need a DAC
bypass) are `test_group!` rows in `src/test_groups.rs`, which gives their tests the off-switch, the
consent check and a `SKULD_LABELS` label. A test joins with `#[fixture(namespaces)] _group: &Group`, not by name. So does `COSCA_TEST_SETUID` (tests that run a setuid-root
copy of `cosca_testbin`, named by `COSCA_TESTCFG_SETUID_HELPER`): CI provisions the helper only in the
Linux `test` job and the macOS root lane, each behind `setuid-lane-check.sh`, and opts in there.
`SKULD_LABELS=setuid` selects its tests, and `setuid_root` the one the Linux root-run step also
runs. So does
`COSCA_TEST_UID_SWITCH` (the tests that run as real root and switch to other real uids), a
`test_group!` row joined with `#[fixture(uid_switch)] _group: &Group`: CI opts in only in the root
lanes that can `setuid` to those uids, which select it with `SKULD_LABELS=root`. So does `COSCA_TEST_TRACER` (the tests that attach a tracer to their own
children, as a debugger does), joined with `#[fixture(tracer_group)] _group: &Group`: CI opts in
in the two tracer steps of the `test` job (debug and release), selected
by `SKULD_LABELS=tracer`; the cgroup step opts in too, for the `namespaces` tests that also trace.
So does `COSCA_TEST_CGROUP` (the tests that need the unconfined cgroup lane), a `test_group!` row joined
with `#[fixture(cgroup)] _group: &Group`: CI opts in in the cgroup step. So does
`COSCA_TEST_DRIVE_MAPPING` (the two drive-mapping tests of `windows_process_cwd`), a `test_group!` row joined with
`#[fixture(drive_mapping)] _group: &Group`, selected by `SKULD_LABELS=drive_mapping`. So does
`COSCA_TEST_ELEVATION` (tests that run commands with real administrator or root privileges), a `test_group!` row
joined with `#[fixture(elevation)] _group: &Group`, selected by `SKULD_LABELS=elevation`. So do the other
Windows groups: `COSCA_TEST_PATH_PROBES` (the `windows_path_resolution` canaries and surveys),
`COSCA_TEST_SHELL_EXECUTE` (`windows_shell_execute`), `COSCA_TEST_SHELL_PROBES`
(`windows_shell_resolution`) and `COSCA_TEST_ELEVATION_ROUTES` (`windows_elevation_routes`), which
are `test_group!` rows like `namespaces`. So does `COSCA_TEST_CTRL_PROXY` (the tests that run the console-event proxy,
which sends Ctrl+C or Ctrl+Break to every process on a console), selected by `SKULD_LABELS=ctrl_proxy`; the Windows test
job has a step of its own for it. So does `COSCA_TEST_WM_CLOSE` (the tests of `stop::send_wm_close`, which post
`WM_CLOSE` to top-level windows of the desktop, open windows and a console, create desktops and a window station, and
start a process on one of them), selected by `SKULD_LABELS=wm_close`, in a step of its own beside the proxy's. The `Test (windows/...)` jobs of `ci.yaml` select them by label, as does `windows-probes.yaml` (weekly, on dispatch).
So does `COSCA_TEST_DEFAULT_TERMINAL` (the Windows tests whose `new_console()` child's console Windows may hand to the
default terminal, which shows it in a window). The Windows test job opts in in each step that runs one: the four suite
steps, and the `CTRL_PROXY` and `WM_CLOSE` steps for the tests that are in two groups.
CI's test jobs turn each off through `.github/test-group-defaults.env` (the `test-group-defaults` action appends it to
`$GITHUB_ENV`) and opt in only in the step that runs it, or, in a job that runs no other tests, in one step right after
the defaults; `devvm/lane-env.sh` applies the same file in a Linux guest.

**Why:** a test that can end in a destructive outcome, or does a visible operation on shared
resources, harms or disturbs whatever machine it runs on when it goes wrong, so the sandbox, not the
test's correctness, has to be what protects it. Principle 9 turns every group on by default, so a bare
test run would reach real system state without a second, explicit opt-in.

**Applies to:** all tests. CI's cgroup lane runs in a fresh cgroup on a throwaway runner
([`ci.yaml`](../.github/workflows/ci.yaml)).

## 11. Prefer a dependency over hand-rolled code

A dependency's bugs that don't affect cosca are its to fix, not a reason to avoid it. A bug that
does affect cosca can disqualify it.

**Why:** rejecting dependencies over bugs that don't touch cosca ends with writing everything by
hand.

**Applies to:** all code.

## 12. Small PRs, split along clean seams

Split a plan or PR wherever it has a clean seam. Stack dependent pieces, and keep every intermediate
step consistent with these principles.

**Why:** a small PR is easier to get right and to review, and a defect fails only its own part.

**Applies to:** plans and PRs.

## 13. A deadline is never early, and never late by its own choice

Every caller-supplied deadline cosca accepts (for example `wait_timeout`, `wait_tree_timeout`, `communicate_timeout`,
`terminate_timeout`, `graceful_shutdown`'s grace, `graceful_shutdown_timeout` and `graceful_shutdown_tree_timeout`)
gets exactly two promises, both checked against a monotonic clock:

- **Never early.** cosca never reports a timeout outcome (`wait_timeout`'s `Ok(None)`/`Ok(false)`,
  `wait_tree_timeout`'s `MembersRemain`, a grace escalating to a kill, a proxy ended as unanswered, a
  `wait_exit` cut by the call's deadline answering `TimedOut`, a graceful shutdown's wait for what its kill
  reached answering `TimedOut`) before `now >= deadline`, or
  `elapsed >= timeout` for an API expressed as a relative timeout instead of an absolute deadline.
  Tests assert this exactly, with no slack: scheduling can only push a call later, never earlier,
  so a passing test never needed a tolerance band.
- **Never late by its own choice.** Every block is armed from the caller's deadline at the moment
  of arming: through the primitive's absolute-deadline API where it has one (tokio's `timeout_at`,
  `event_listener::wait_deadline`), otherwise a remaining time recomputed from that deadline
  immediately before each blocking call — `kevent`, `ppoll` and `WaitFor*` all take a relative
  timeout, not an absolute deadline, so this is the common case, not the exception. Never a
  duration computed earlier and reused. No new round of work starts once the deadline has passed.
  A single non-blocking final check at expiry (principle 8's "re-reads state at expiry and reports
  what it finds") is required and is not itself a new round of work: it looks once, at most, and
  reports what it finds, without starting further work contingent on the answer. This is proved
  structurally, not by timing: a `#[cfg(test)]` seam reports the deadline (or remaining time) a
  wait was actually armed with, or whether a blocking call happened at all, and a test clock
  advanced past the deadline shows the next check returning without another round. That seam is
  introduced by [#207] (the cgroup drain waits); [#242] tracks the gap until it lands. The macOS
  kqueue wait ([#240]) has no seam: what it does after a `kevent` that returned no event is a pure
  function with a value table, and real-clock tests cover the rest.

  A send to a tree is not cut. A timeout never stops a tree kill ([#1076]), and a kill or a tree walk's
  stop that comes while another call is sending to the same tree waits for its turn: those sends are
  finite and wait for no exit.

cosca promises no upper bound on how late after the deadline it actually reports the outcome —
scheduler, load, a suspended process, or a waiting primitive's own rounding below its API can delay
that by any amount. No test may assert one, including a "returns promptly" check: an assertion of
the shape "elapsed is small" or "elapsed is less than X" is the forbidden upper bound regardless of
how generous X is or how the assertion is phrased.

**Why:** a wall-clock assertion with a tolerance band (`elapsed <= deadline + slack`, or "returns
promptly") is a bet that the test machine, and the waiting primitive's own internals, are fast
enough that day — it passes by luck and fails under load, and the slack itself is exactly wide
enough to hide the busy-poll and early-return bugs it exists to catch. A structural check proves
the property regardless of machine speed or of what a dependency does below its own API.

`main` does not fully follow this yet: [#242] tracks the known violations, each closed by the
stacked fix PR that resolves it.

**Applies to:** every caller-supplied deadline and every wait that arms one.

[tokio shutdown.rs]: https://github.com/tokio-rs/tokio/blob/tokio-1.53.1/tokio/src/runtime/blocking/shutdown.rs#L51-L54
[sd-event.c]: https://github.com/systemd/systemd/blob/885fe07ee37cff7316680b5088d11081e01813b1/src/libsystemd/sd-event/sd-event.c#L3753-L3765
[runc CHANGELOG]: https://github.com/opencontainers/runc/blob/41b74772b651b3b42a1f04a43a803db16f0e7e9b/CHANGELOG.md?plain=1#L1217-L1220
[#194]: https://github.com/bindreams/cosca/issues/194
[#201]: https://github.com/bindreams/cosca/pull/201
[#207]: https://github.com/bindreams/cosca/pull/207
[#210]: https://github.com/bindreams/cosca/pull/210
[#240]: https://github.com/bindreams/cosca/pull/240
[#242]: https://github.com/bindreams/cosca/issues/242
[#1076]: https://github.com/bindreams/cosca/issues/1076
