use std::sync::Arc;
use std::time::Duration;

use super::{ExitEvents, SharedWatch};
use crate::error::Error;
use crate::identity::{short_info, FakeKernel, HostKernel, ProcessId};
use crate::os_process::drive::{exited_held, Step, Waitable as _};
use crate::os_process::macos::kqueue::{test_hooks::send_signal, Kqueue};
use crate::os_process::macos::macos_tests::{a_running_child_with_a_watch, blocker};
use crate::os_process::macos::MacosProcess;
use crate::os_process::poll::is_readable;
use crate::os_process::{Exit, OsProcess as _, WaitFor};
use crate::test_child::traced_orphan::TracedOrphan;
use crate::test_child::{exhaust_fds, wait_until_zombie};
use crate::test_groups::{tracer_group, Group};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::tracer::{self, Mode, Report, Tracee};
use crate::wait::macos::{drain_exit_events, reap_registration, TracerWatch};

/// `(NOTE_REAP, NOTE_EXIT)` of the process, taken from the kqueue `wait`'s first look armed.
fn drained(wait: &ExitEvents<'_>) -> (bool, bool) {
    let kq = &wait.armed.as_ref().expect("the first look armed the kqueue").kq;
    drain_exit_events(kq, wait.pid, &mut TracerWatch::default()).expect("read the kqueue's events")
}

/// A look that failed for want of a descriptor, and in no other way.
fn is_refused_with_emfile(look: &Result<Step<'_, ()>, Error>) -> bool {
    matches!(look, Err(Error::Io(e)) if e.raw_os_error() == Some(libc::EMFILE))
}

// MacosChild =====

/// An exit wait whose registration found the pid past registration (`ESRCH`, a refusal row) has no
/// event to come, so a look at a running child is a recheck, never a wait on its kqueue.
///
/// Mutant: `ExitEvents::look` drops the `unarmed` branch, so the look is `Step::Wait` on a kqueue
/// nothing will ever signal.
#[skuld::test]
fn an_exit_wait_that_found_no_registration_rechecks_instead_of_waiting() {
    // The adoption's reap registration is made (and never fires: nothing here reads that queue); the
    // exit wait's, the second, is refused.
    let (_child, stdin, _id, mac, kernel) = a_running_child_with_a_watch(|pid| {
        FakeKernel::over(&HostKernel)
            .on_subscribe(reap_registration(pid))
            .on_subscribe_refused(reap_registration(pid), libc::ESRCH)
    });
    let mut wait = mac.exit_wait();
    assert!(
        matches!(wait.look(), Ok(Step::Recheck)),
        "no event will come: the look must not wait"
    );
    assert!(
        kernel.all_rows_taken(),
        "the adoption made its registration and the exit wait's was refused"
    );
    drop(wait);
    drop(stdin);
}

/// A drain that read the child's `NOTE_EXIT` and `NOTE_REAP` (the child was reaped after the wait
/// was armed) is read as the pid gone: the look is `Done`. The gone pid is what answers: the fired
/// shared watch alone would be a `Recheck`.
///
/// Mutant: `ExitEvents::look` answers `Recheck` for any drained `NOTE_EXIT` before it asks `exited`,
/// so a reaped child is rechecked for ever.
#[skuld::test]
fn an_exit_wait_whose_drain_read_the_reap_is_done_because_the_pid_is_gone() {
    let (mut child, stdin, id, mac, _kernel) = a_running_child_with_a_watch(|_| FakeKernel::over(&HostKernel));
    let mut wait = mac.exit_wait();
    assert!(matches!(wait.look(), Ok(Step::Wait(_))), "the child runs");
    drop(stdin);
    wait_until_zombie(id.pid());
    child.wait().unwrap();
    assert!(
        matches!(wait.look(), Ok(Step::Done(()))),
        "NOTE_EXIT and NOTE_REAP were drained, and the pid is gone"
    );
}

/// A look at a child that has exited is `Done` with no registration of the wait's own: the refusal
/// stated for it stays untaken.
///
/// Mutant: `ExitEvents::look` arms the kqueue before it asks `exited`, so the look is the refusal.
#[skuld::test]
fn an_exit_wait_on_an_exited_child_registers_nothing() {
    // The adoption's reap registration is the first; the wait's would be the second.
    let (_child, stdin, id, mac, kernel) = a_running_child_with_a_watch(|pid| {
        FakeKernel::over(&HostKernel)
            .on_subscribe(reap_registration(pid))
            .on_subscribe_refused(reap_registration(pid), libc::EMFILE)
    });
    drop(stdin);
    wait_until_zombie(id.pid());
    assert!(
        matches!(mac.exit_wait().look(), Ok(Step::Done(()))),
        "a zombie has exited"
    );
    assert!(!kernel.all_rows_taken(), "the wait registered nothing");
}

/// An exit after the first look's first ask and before its kqueue is armed is seen by the ask after
/// the arming. The records say running, then a zombie; the child itself still runs, so no event comes.
///
/// Mutant: the second ask is skipped, so the look is `Step::Wait` for an exit that is over.
#[skuld::test]
fn an_exit_between_the_first_ask_and_the_arming_is_seen_by_the_second_ask() {
    let (_child, stdin, _id, mac, kernel) = a_running_child_with_a_watch(|pid| {
        FakeKernel::over(&HostKernel)
            .on_short_bsd(pid, Ok(short_info(std::process::id(), libc::SRUN)))
            .on_short_bsd(pid, Ok(short_info(std::process::id(), libc::SZOMB)))
    });
    assert!(
        matches!(mac.exit_wait().look(), Ok(Step::Done(()))),
        "the ask after the arming finds the zombie"
    );
    assert!(kernel.all_rows_taken(), "the look asked twice");
    drop(stdin);
}

/// A look at a running child whose registration is refused (`EMFILE`) fails with that error: it neither
/// rechecks for ever nor says the child has exited.
///
/// Mutant: `ExitEvents::look` answers `Recheck` for a kqueue that could not be armed.
#[skuld::test]
fn an_exit_wait_on_a_running_child_fails_when_its_registration_is_refused() {
    // The adoption's reap registration is the first; the wait's is the second.
    let (_child, _stdin, _id, mac, kernel) = a_running_child_with_a_watch(|pid| {
        FakeKernel::over(&HostKernel)
            .on_subscribe(reap_registration(pid))
            .on_subscribe_refused(reap_registration(pid), libc::EMFILE)
    });
    assert!(
        is_refused_with_emfile(&mac.exit_wait().look()),
        "the refusal is the look's error"
    );
    assert!(kernel.all_rows_taken(), "the wait's registration was refused");
}

// MacosProcess =====

/// [`an_exit_wait_on_a_running_child_fails_when_its_registration_is_refused`], for a process opened by
/// its identity.
///
/// Mutant: as there.
#[skuld::test]
fn a_process_wait_on_a_running_process_fails_when_its_registration_is_refused() {
    let (_child, id) = blocker();
    let kernel =
        Arc::new(FakeKernel::over(&HostKernel).on_subscribe_refused(reap_registration(id.pid()), libc::EMFILE));
    let p = MacosProcess::open(Arc::clone(&kernel), id)
        .unwrap()
        .expect("a live process opens");
    assert!(
        is_refused_with_emfile(&p.exit_wait().look()),
        "the refusal is the look's error"
    );
    assert!(kernel.all_rows_taken(), "the wait's registration was refused");
}

/// An event that comes while a look asks for the exit is still queued for the wait the look returns.
/// Every read of the process's record sends it a `SIGWINCH`, which it ignores, so the ask after the
/// arming queues a `NOTE_SIGNAL`, as a tracer attaching then would.
///
/// Mutant: `ExitEvents::look` drains the kqueue after it asks, not before: the event is taken and the
/// wait would sleep.
#[skuld::test]
fn an_event_during_the_ask_stays_queued_for_the_wait() {
    let (_child, id) = blocker();
    let pid = id.pid();
    let kernel = FakeKernel::over(&HostKernel).on_every_short_bsd(pid, move || {
        send_signal(pid, libc::SIGWINCH);
        Ok(short_info(std::process::id(), libc::SRUN))
    });
    let p = MacosProcess::open(kernel, id).unwrap().expect("a live process opens");
    let mut wait = p.exit_wait();
    let Ok(Step::Wait(WaitFor::Readable(edge))) = wait.look() else {
        panic!("an untraced running process is waited on");
    };
    assert!(
        is_readable(edge).expect("look"),
        "the signal sent during the ask must wake the wait"
    );
}

/// Two waits on one open: a look of the one takes the exit from its own kqueue and leaves the other's.
///
/// The drained flag is asserted, not that the kqueue is readable: the process is this one's child, and its
/// `SIGCHLD`, which can come after the zombie state, makes a kqueue readable too.
///
/// Mutant: the two waits share one kqueue, so the first's look takes the exit from the second.
#[skuld::test]
fn a_look_of_one_wait_leaves_the_exit_to_another() {
    let (mut child, id) = blocker();
    let p = MacosProcess::open(HostKernel, id)
        .unwrap()
        .expect("a live process opens");
    let mut first = ExitEvents::new(&HostKernel, id.pid(), &p, SharedWatch::Process(&p.watch));
    let mut second = ExitEvents::new(&HostKernel, id.pid(), &p, SharedWatch::Process(&p.watch));
    assert!(matches!(first.look(), Ok(Step::Wait(_))), "the process runs");
    assert!(matches!(second.look(), Ok(Step::Wait(_))), "the process runs");

    child.kill().expect("kill");
    // `NOTE_EXIT` precedes the zombie state, so the event is queued on both kqueues by now.
    wait_until_zombie(id.pid());
    assert!(matches!(first.look(), Ok(Step::Done(()))), "a zombie has exited");
    let (_reaped, exited) = drained(&second);
    assert!(exited, "the second wait's NOTE_EXIT is still on its kqueue");
}

/// [`an_exit_wait_on_an_exited_child_registers_nothing`], for a process opened by its identity.
///
/// Mutant: as there.
#[skuld::test]
fn a_process_wait_on_an_exited_process_registers_nothing() {
    let (mut child, id) = blocker();
    let kernel =
        Arc::new(FakeKernel::over(&HostKernel).on_subscribe_refused(reap_registration(id.pid()), libc::EMFILE));
    let p = MacosProcess::open(Arc::clone(&kernel), id)
        .unwrap()
        .expect("a live process opens");
    child.kill().expect("kill");
    wait_until_zombie(id.pid());
    assert!(
        matches!(p.exit_wait().look(), Ok(Step::Done(()))),
        "a zombie has exited"
    );
    assert!(!kernel.all_rows_taken(), "the wait registered nothing");
}

/// With no descriptor to spare, a wait on a process that has exited returns: for a [`MacosProcess`]
/// whose exit watch an earlier look armed, and for a child, whose watch its adoption armed.
///
/// Mutant: `ExitEvents::look` makes the kqueue before it asks `exited`: `EMFILE`.
#[skuld::test]
fn a_wait_on_an_exited_process_needs_no_descriptor() {
    let Some(done) = own_process(
        test_path!(a_wait_on_an_exited_process_needs_no_descriptor),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let (_child, stdin, id, mac, _kernel) = a_running_child_with_a_watch(|_| FakeKernel::over(&HostKernel));
    let p = MacosProcess::open(HostKernel, id)
        .unwrap()
        .expect("a live process opens");
    assert!(
        matches!(p.exited(), Ok(Exit::Running(_))),
        "the look that arms the watch"
    );
    drop(stdin);
    wait_until_zombie(id.pid());

    let restore = exhaust_fds(&done);
    let spare = Kqueue::new();
    let process = exited_held(&p, None);
    let child = exited_held(&mac, None);
    drop(restore);
    assert_eq!(
        spare.as_ref().err().and_then(|e| crate::error::first_os_code(e)),
        Some(libc::EMFILE),
        "the precondition: no descriptor is left"
    );
    assert!(matches!(process, Ok(true)), "{process:?}");
    assert!(matches!(child, Ok(true)), "{child:?}");
}

/// A registration that found the pid past registration (`ESRCH`, a refusal row) has no event to come, so
/// a look at a running process is a recheck.
///
/// Mutants: `ExitEvents::look` drops the `unarmed` branch; `MacosProcess` keeps the default
/// `exit_wait`. Either look is `Step::Wait`.
#[skuld::test]
fn a_process_wait_whose_registration_finds_no_process_is_a_recheck() {
    let (_child, id) = blocker();
    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_subscribe_refused(reap_registration(id.pid()), libc::ESRCH));
    let p = MacosProcess::open(Arc::clone(&kernel), id)
        .unwrap()
        .expect("a live process opens");
    let mut wait = p.exit_wait();
    assert!(
        matches!(wait.look(), Ok(Step::Recheck)),
        "no event will come: the look must not wait"
    );
    assert!(kernel.all_rows_taken(), "the wait's registration was refused");
}

/// A tracer that attaches after the look wakes the wait of a [`MacosProcess`], whose next look finds
/// that the exit may be withheld. The ordering edge is the helper's `attached`: it follows `PT_ATTACH`,
/// which sends the `SIGSTOP`, and XNU posts `NOTE_SIGNAL` before any disposition check.
///
/// A `SIGCHLD` wakes the wait too, but none comes here: the helper, whose launch reaps the `codesign` it
/// runs, is started before the first look arms the wait and runs until the end, and a traced child's stops are
/// told to its tracer alone.
///
/// Mutants: `MacosProcess` keeps the default `exit_wait`, so the look lends the shared watch; the wait
/// registers no `NOTE_SIGNAL`. Either way nothing is readable after the attach.
#[skuld::test]
fn a_tracer_attaching_after_the_look_wakes_a_process_wait(#[fixture(tracer_group)] _group: &Group) {
    let (tracee, _) = tracer::spawn_tracee(Tracee::Plain);
    let helper = tracer::start(Mode::Hold);
    let id = ProcessId::of(tracee.pid()).found().expect("identity of live child");
    let p = MacosProcess::open(HostKernel, id)
        .unwrap()
        .expect("a live process opens");
    let mut wait = p.exit_wait();
    let Ok(Step::Wait(WaitFor::Readable(edge))) = wait.look() else {
        panic!("an untraced running process is waited on");
    };
    assert!(!is_readable(edge).expect("look"), "nothing has happened yet");

    let mut helper = helper.attach_shared(&tracee);
    assert_eq!(helper.recv(), Report::Attached);
    assert!(
        is_readable(edge).expect("look"),
        "the attach's SIGSTOP must wake the wait"
    );
    assert!(
        matches!(wait.look(), Ok(Step::Recheck)),
        "the tracer holds the process, so its exit may be withheld"
    );

    drop(wait);
    tracee.kill().expect("kill");
    assert_eq!(helper.recv(), Report::Exited);
    helper.signal();
    assert_eq!(helper.recv(), Report::Reaped);
    drop(helper);
    tracee.wait().expect("the handed-back zombie is ours to reap");
}

/// A process that asks to be traced and exits, whose parent then exits without waiting for it, sends
/// this process no `NOTE_EXIT`: its reap is what wakes the wait. A look made while the parent has not
/// waited for it reads the zombie itself.
///
/// The drained flags are asserted, not that the kqueue is readable: the parent is this process's child,
/// so its `SIGCHLD` makes the kqueue readable whatever the traced process did.
///
/// Mutants: `reap_registration` asks for no `NOTE_REAP`; `ExitWatch::look` answers `Recheck` for a zombie
/// whose watch has not fired.
#[skuld::test]
fn a_process_that_asked_to_be_traced_wakes_a_foreign_wait_when_its_parent_exits(
    #[fixture(tracer_group)] _group: &Group,
) {
    let mut orphan = TracedOrphan::spawn();
    let id = ProcessId::of(orphan.pid)
        .found()
        .expect("identity of the running process");
    let p = MacosProcess::open(HostKernel, id)
        .unwrap()
        .expect("a live process opens");
    let mut wait = ExitEvents::new(&HostKernel, id.pid(), &p, SharedWatch::Process(&p.watch));
    assert!(
        matches!(wait.look(), Ok(Step::Wait(_))),
        "it runs, and nothing traces it"
    );
    // Another open, whose watch is armed too: a look at `p` that reads the zombie would settle every later
    // look at it, the last one here included.
    let looked_at = MacosProcess::open(HostKernel, id)
        .unwrap()
        .expect("a live process opens");
    assert!(matches!(looked_at.exited(), Ok(Exit::Running(_))), "it runs");

    orphan.ask_to_be_traced();
    orphan.exit_unreaped();
    assert_eq!(
        drained(&wait),
        (false, false),
        "(NOTE_REAP, NOTE_EXIT): XNU withholds the exit, and nothing has reaped the process"
    );
    let zombie = exited_held(&looked_at, Some(Duration::ZERO));
    assert!(matches!(zombie, Ok(true)), "one look reads the zombie: {zombie:?}");
    assert!(
        matches!(looked_at.exit_wait().look(), Ok(Step::Done(()))),
        "so does a new wait's first look"
    );

    orphan.end_parent();
    assert_eq!(
        drained(&wait),
        (true, false),
        "(NOTE_REAP, NOTE_EXIT): the reap is the only event that ends this wait"
    );
    assert!(matches!(wait.look(), Ok(Step::Done(()))), "the process is gone");
}
