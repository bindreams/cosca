//! Test-only record of every signal cosca sends to a process, and how it addressed it.
//!
//! An entry is written immediately AFTER the syscall, whatever the syscall answers: a `kill(2)`
//! that fails with `ESRCH` still records, so a test sees an attempt that reached the OS. A send
//! that was skipped leaves no record, so an entry is evidence the call was made, not that the
//! signal arrived: a test that needs the effect reads the target's status. A [`GroupStep`] send (to
//! a group, its leader or a member, signal 0 included) is written by
//! [`send_signal`](crate::containment::unix::send_signal) or
//! [`probe_signal`](crate::containment::unix::probe_signal) after the syscall returned, with the
//! signal number it handed the syscall. Where a test seam answers in the kernel's place, no syscall
//! is made, and the step is still recorded. A send to one process is one [`Entry`], written by the
//! function that addresses it (a pidfd's, an audit token's) once per call, with the number of attempts
//! the call took (an audit-token send that meets an `exec` sends again); the route is the one its
//! caller names ([`Via`]). The group steps and those sends are two logs; [`Capture::ordered_steps`]
//! merges them in the order the thread took them.

use std::cell::RefCell;

use crate::signal::Sig;

/// What addressed the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "each platform feeds a subset")]
pub(crate) enum Via {
    /// A pidfd: Linux's one route to a single process, whether the child's own or opened by identity.
    Pidfd,
    Pid,
    /// macOS: the child's own handle, an audit token the spawn checked.
    Handle,
    /// macOS: a process opened by its identity (a tree walk's member, a marker holder).
    Identity,
}

pub(crate) type Entry = (u32, Sig, Via);

/// One step of a send to a process group, in order: a check of the root, or a send.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupStep {
    /// The root's pid was checked to still name its group.
    Check,
    /// The signal (its number) to the whole group.
    Group(Route, i32),
    /// The signal (its number) to the leader alone, after the group's was refused.
    Leader(Route, i32),
    /// A member's resend: the member's pid, and the signal's number.
    Member(Route, u32, i32),
}

#[cfg(unix)]
impl GroupStep {
    /// A send of signal 0, which asks whether its target exists and delivers nothing.
    fn is_probe(self) -> bool {
        matches!(
            self,
            GroupStep::Group(_, 0) | GroupStep::Leader(_, 0) | GroupStep::Member(_, _, 0)
        )
    }
}

/// Asserts that the first step is `signo` sent to the whole group through the root's pidfd, before
/// any resend, and that nothing went to the group by its number.
#[cfg(all(target_os = "linux", test))]
#[track_caller]
pub(crate) fn assert_group_signalled_first_through_the_pidfd(steps: &[GroupStep], signo: i32) {
    assert_eq!(steps.first(), Some(&GroupStep::Group(Route::Pidfd, signo)), "{steps:?}");
    assert!(
        !steps.iter().any(|s| matches!(s, GroupStep::Group(Route::Number, _))),
        "nothing went by the group's number: {steps:?}"
    );
}

/// How a [`GroupStep`] send named its target.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "only Linux sends through a pidfd")]
pub(crate) enum Route {
    Pidfd,
    Number,
}

/// One step in the order this thread took it, across the group steps and the sends to one process,
/// which are kept in separate logs.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrderedStep {
    Group(GroupStep),
    /// A send to one process: the pid, and the signal's number.
    Process(u32, i32),
}

thread_local! {
    // Each record of this log and the group log carries its place in this thread's one sequence.
    static LOG: RefCell<Option<Vec<(u64, Entry, u32)>>> = const { RefCell::new(None) };
    #[cfg(unix)]
    static GROUP: RefCell<Option<Vec<(u64, GroupStep)>>> = const { RefCell::new(None) };
    #[cfg(unix)]
    static SEQUENCE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The next place in this thread's sequence of records.
#[cfg(unix)]
fn next_place() -> u64 {
    SEQUENCE.with(|next| {
        let place = next.get();
        next.set(place + 1);
        place
    })
}

/// Records one step of a send to a process group on this thread, if a [`Capture`] is live.
#[cfg(unix)]
pub(crate) fn record_group(step: GroupStep) {
    GROUP.with(|log| {
        if let Some(steps) = log.borrow_mut().as_mut() {
            steps.push((next_place(), step));
        }
    });
}

/// Records one send call on this thread, which took `attempts` sends, if a [`Capture`] is live.
pub(crate) fn record(pid: u32, sig: Sig, via: Via, attempts: u32) {
    LOG.with(|log| {
        if let Some(entries) = log.borrow_mut().as_mut() {
            entries.push((next_place(), (pid, sig, via), attempts));
        }
    });
}

/// Collects this thread's send attempts until dropped.
pub(crate) struct Capture(());

impl Capture {
    pub(crate) fn start() -> Capture {
        LOG.with(|log| {
            let mut log = log.borrow_mut();
            assert!(log.is_none(), "a send-log capture is already live on this thread");
            *log = Some(Vec::new());
        });
        #[cfg(unix)]
        GROUP.with(|log| *log.borrow_mut() = Some(Vec::new()));
        Capture(())
    }

    pub(crate) fn entries(&self) -> Vec<Entry> {
        LOG.with(|log| {
            let log = log.borrow();
            log.as_ref()
                .expect("a live capture has a log")
                .iter()
                .map(|&(_, entry, _)| entry)
                .collect()
        })
    }

    /// The attempts each entry of [`entries`](Self::entries) took, in the same order.
    #[cfg(target_os = "macos")]
    pub(crate) fn attempts(&self) -> Vec<u32> {
        LOG.with(|log| {
            let log = log.borrow();
            log.as_ref()
                .expect("a live capture has a log")
                .iter()
                .map(|&(_, _, attempts)| attempts)
                .collect()
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn via(&self, via: Via) -> Vec<Entry> {
        let mut entries = self.entries();
        entries.retain(|&(_, _, sent_via)| sent_via == via);
        entries
    }

    /// The pid of each `SIGKILL` to one process, in the order this thread sent them.
    #[cfg(unix)]
    pub(crate) fn killed_pids(&self) -> Vec<u32> {
        self.entries()
            .into_iter()
            .filter(|&(_, sig, _)| sig == Sig::Kill)
            .map(|(pid, ..)| pid)
            .collect()
    }

    /// Whether `sig` was sent to `pid`, by whatever route: the send was made, which a root reaped
    /// before its status could be read still shows.
    #[cfg(any(feature = "tokio", target_os = "macos"))]
    pub(crate) fn sent(&self, pid: u32, sig: Sig) -> bool {
        self.entries().iter().any(|&(p, s, _)| p == pid && s == sig)
    }
}

impl Capture {
    /// The group steps (no signal-0 probe) and the sends to one process together, in the order
    /// this thread took them.
    #[cfg(unix)]
    pub(crate) fn ordered_steps(&self) -> Vec<OrderedStep> {
        let mut steps: Vec<(u64, OrderedStep)> = GROUP.with(|log| {
            let log = log.borrow();
            log.as_ref()
                .expect("a live capture has a log")
                .iter()
                .filter(|(_, step)| !step.is_probe())
                .map(|&(place, step)| (place, OrderedStep::Group(step)))
                .collect()
        });
        LOG.with(|log| {
            let log = log.borrow();
            let sends = log.as_ref().expect("a live capture has a log");
            steps.extend(
                sends
                    .iter()
                    .map(|&(place, (pid, sig, _), _)| (place, OrderedStep::Process(pid, sig.as_libc()))),
            );
        });
        steps.sort_by_key(|&(place, _)| place);
        steps.into_iter().map(|(_, step)| step).collect()
    }

    /// Ends the capture: `Err` unless it holds an attempted send of `signo` (to a group, a group's leader, or
    /// a member by its identity), whatever the syscall answered. Lets a test's stop action fail by assertion
    /// when its send sent nothing. A check of the root is no send. A cgroup leaf's sends to its members are
    /// recorded elsewhere and are not seen here.
    #[cfg(unix)]
    pub(crate) fn require_a_send(self, signo: i32) -> Result<(), crate::error::Error> {
        let attempted = self.ordered_steps().into_iter().any(|step| match step {
            OrderedStep::Group(GroupStep::Group(_, sent) | GroupStep::Leader(_, sent)) => sent == signo,
            OrderedStep::Process(_, sent) => sent == signo,
            OrderedStep::Group(_) => false,
        });
        if attempted {
            Ok(())
        } else {
            Err(crate::error::Error::Io(std::io::Error::other(format!(
                "no send of signal {signo} was attempted"
            ))))
        }
    }
}

impl Capture {
    /// The checks and the signals of the sends to process groups, in order: no signal-0 probe.
    #[cfg(unix)]
    pub(crate) fn group_steps(&self) -> Vec<GroupStep> {
        let mut steps = self.group_steps_with_probes();
        steps.retain(|step| !step.is_probe());
        steps
    }

    /// Every step of the sends to process groups, in order, the signal-0 probes included.
    #[cfg(unix)]
    pub(crate) fn group_steps_with_probes(&self) -> Vec<GroupStep> {
        GROUP.with(|log| {
            let log = log.borrow();
            log.as_ref()
                .expect("a live capture has a log")
                .iter()
                .map(|&(_, step)| step)
                .collect()
        })
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        LOG.with(|log| *log.borrow_mut() = None);
        #[cfg(unix)]
        GROUP.with(|log| *log.borrow_mut() = None);
    }
}
