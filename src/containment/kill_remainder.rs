//! What the kills of a handle reached, or could not observe, and no wait has settled ([`KillRemainder`]).

use std::collections::hash_map::{Entry, HashMap};

use crate::containment::tree_kill::{Earlier, Listed, Placing, Unnamed, Unobservable};
use crate::identity::ProcessId;
use crate::os_process::ExitFacts;

/// What a later waiting kill of the tree answers for besides the drain edge, whatever that edge proves: the edge can say
/// that the tree is empty before a member's own exit shows, and it says nothing of a member the kill could not name.
/// Each member is held once. A [`KillWait`](crate::containment::KillWait) borrows the record and takes each member out
/// as it settles it: from then on the member's number may name another process.
///
/// For a wait alone, never for a send: absence here does not show that no kill reached a member, and a member not placed
/// was not shown reached.
#[derive(Debug, Default)]
pub(crate) struct KillRemainder(std::sync::Mutex<Remainder>);

#[derive(Debug, Default)]
struct Remainder {
    /// The members with an identity, each with its place in the order they were first recorded.
    members: HashMap<ProcessId, (u64, Standing)>,
    /// How many members were recorded: the next one's place.
    recorded: u64,
    /// What no later call can look for, in the order met. Never taken out.
    unobservable: Vec<Unobservable>,
    /// A kill that landed left the root to place. Only the record that its exit is certain settles it
    /// ([`root_unplaced`](Self::root_unplaced)).
    root: bool,
}

/// What is known of a recorded member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// A kill reached it, so a wait for it waits for an exit already caused.
    Reached,
    /// It was listed before a kill that landed, and could not be placed after it.
    Unplaced(Listed),
}

impl Remainder {
    /// Records `member` as `standing`. One recorded already keeps its place in the order.
    fn hold(&mut self, member: ProcessId, standing: Standing) {
        match self.members.entry(member) {
            Entry::Occupied(held) => debug_assert!(
                held.get().1 == Standing::Reached && standing == Standing::Reached,
                "a member that a kill could not place is recorded by one kill: {member:?}"
            ),
            Entry::Vacant(free) => {
                free.insert((self.recorded, standing));
                self.recorded += 1;
            }
        }
    }

    /// What `of` makes of each member, in the order they were first recorded.
    fn in_order<T>(&self, of: impl Fn(ProcessId, Standing) -> Option<T>) -> Vec<T> {
        let mut found: Vec<(u64, T)> = self
            .members
            .iter()
            .filter_map(|(&id, &(at, standing))| Some((at, of(id, standing)?)))
            .collect();
        found.sort_unstable_by_key(|&(at, _)| at);
        found.into_iter().map(|(_, found)| found).collect()
    }

    /// The members a kill reached that no wait has settled.
    fn reached(&self) -> Vec<ProcessId> {
        self.in_order(|id, standing| match standing {
            Standing::Reached => Some(id),
            Standing::Unplaced(_) => None,
        })
    }

    /// Whether the root is to be placed: one whose exit is certain by its record, `exit`, is settled.
    fn root_unplaced(&self, exit: Option<&ExitFacts>) -> bool {
        self.root && !exit.is_some_and(ExitFacts::is_certain)
    }

    /// Whether no kill left anything it could not observe.
    fn recorded_whole(&self) -> bool {
        let reached = |&(_, standing): &(u64, Standing)| standing == Standing::Reached;
        self.unobservable.is_empty() && !self.root && self.members.values().all(reached)
    }

    /// Whether `member` is still to place.
    fn is_unplaced(&self, member: ProcessId) -> bool {
        matches!(self.members.get(&member), Some((_, Standing::Unplaced(_))))
    }
}

impl KillRemainder {
    fn lock(&self) -> std::sync::MutexGuard<'_, Remainder> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records what one kill left to a wait: the members it `reached`, and what it could not observe. Only the kill of a
    /// tree the kernel names (a cgroup leaf, a Job Object) leaves the second, and only when it lands: the tree is then
    /// killed, and no later kill is made of it. So each of them is recorded once.
    pub(crate) fn record(&self, reached: impl IntoIterator<Item = ProcessId>, unnamed: &[Unnamed]) {
        let mut held = self.lock();
        debug_assert!(
            unnamed.is_empty() || held.recorded_whole(),
            "a second kill left what it could not observe: {unnamed:?} beside {held:?}"
        );
        for member in reached {
            held.hold(member, Standing::Reached);
        }
        for unnamed in unnamed {
            match unnamed {
                Unnamed::Unobservable(what) => held.unobservable.push(what.clone()),
                Unnamed::Unplaced(unplaced) => held.hold(unplaced.member.id, Standing::Unplaced(unplaced.member)),
                Unnamed::Root(_) => held.root = true,
            }
        }
    }

    /// The members a later wait looks for.
    #[cfg(all(test, any(target_os = "linux", windows)))]
    pub(crate) fn unsettled(&self) -> Vec<ProcessId> {
        self.lock().reached()
    }

    /// The members to place.
    pub(crate) fn unplaced(&self) -> Vec<Listed> {
        self.lock().in_order(|_, standing| match standing {
            Standing::Reached => None,
            Standing::Unplaced(member) => Some(member),
        })
    }

    /// [`Remainder::root_unplaced`], under the lock.
    pub(crate) fn root_unplaced(&self, exit: Option<&ExitFacts>) -> bool {
        self.lock().root_unplaced(exit)
    }

    /// Records where a later call found the members of [`unplaced`](Self::unplaced), and answers what the call is left
    /// with. One that another call took out, or showed reached, meanwhile stays as that call left it, and is no failure
    /// of this call, though it could not place it. If `placing` says that the root does not run, the caller has
    /// recorded it in `exit`.
    pub(crate) fn placed(&self, placing: Placing, exit: Option<&ExitFacts>) -> Earlier {
        let mut held = self.lock();
        for member in &placing.reached {
            if let Some((_, standing)) = held.members.get_mut(member) {
                *standing = Standing::Reached;
            }
        }
        let root = placing.root.and_then(Result::err);
        let root = root.filter(|_| held.root_unplaced(exit));
        let members = placing.unplaced.into_iter();
        let members = members.filter(|unplaced| held.is_unplaced(unplaced.member.id));
        Earlier {
            reached: held.reached(),
            unnamed: held
                .unobservable
                .iter()
                .cloned()
                .map(Unnamed::Unobservable)
                .chain(members.map(Unnamed::Unplaced))
                .chain(root.map(Unnamed::Root))
                .collect(),
        }
    }

    /// Takes out `member`, which a wait settled. One settled already, by another wait, is not there.
    pub(crate) fn settle(&self, member: ProcessId) {
        self.lock().members.remove(&member);
    }
}

#[cfg(test)]
#[path = "kill_remainder_tests.rs"]
mod kill_remainder_tests;
