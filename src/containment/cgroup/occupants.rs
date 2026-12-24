//! What holds a leaf that cannot be removed: the look for it, and the clause a report of a leaf left
//! behind carries.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};

use super::dir::{gone_io, list_children, members_under, open_beneath, procs_of, step_fault, Failure, Members, Tree};
use super::{first_listed, parse_procs_line, LeafDir, ProcsLine, Swept, WalkStep};

impl LeafDir {
    /// Look once, through the held directories, for what can keep the leaf's `rmdir` answering
    /// `EBUSY`: a mount on it, the processes in it, its child cgroups and the processes in or under
    /// each. Each pid is listed once, where first found. A mount on the leaf that its held directory
    /// does not show, such as one made in a mount namespace entered after the leaf was made, is not
    /// found. The look changes nothing: the cgroups it visits are not recorded in the leaf's
    /// [`Swept`].
    pub(crate) fn occupants(&self, arrival: Arrival) -> OccupantsOutcome {
        use rustix::io::Errno;

        let mut tree = Tree::new();
        let mounted = match step_fault(&tree, Tree::ROOT, WalkStep::Open)
            .and_then(|()| open_beneath(self.parent(), self.name()))
        {
            Err(Errno::XDEV) => Ok(true),
            // As in `rmdir`: the name leads to no directory, so to none with a mount on it.
            Ok(_) | Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => Ok(false),
            Err(e) => Err(io::Error::from(e)),
        };
        let mut seen = std::collections::HashSet::new();
        let mut listed = |line: &str| Some(parse_procs_line(line)).filter(|line| first_listed(line, &mut seen));
        let procs = match self.read("cgroup.procs") {
            Ok(content) => Ok(content.lines().filter_map(&mut listed).collect()),
            Err(e) if gone_io(&e) => return OccupantsOutcome::Gone,
            Err(e) => Err(e),
        };
        let mut unlisted = None;
        // Lists the leaf only: `members_of_child` opens each child and reports its own failure.
        match list_children(&mut tree, Tree::ROOT, self.dir(), true, &mut unlisted) {
            Ok(()) => {}
            Err(Failure::RootGone(_)) => return OccupantsOutcome::Gone,
            Err(Failure::Other { first, .. }) => unlisted = Some(first),
        }
        let children = tree
            .nodes
            .drain(1..)
            .map(|node| {
                let members = members_of_child(self.dir(), &node.name);
                ChildCgroup {
                    name: node.name,
                    lines: members.lines.iter().filter_map(|line| listed(line)).collect(),
                    behind_a_mount: members.behind_a_mount,
                    unread: members.unread,
                }
            })
            .collect();
        OccupantsOutcome::Found(Occupants {
            arrival,
            mounted,
            procs,
            children,
            unlisted,
        })
    }
}

/// The members of the child cgroup `name` of `leaf` and of every cgroup under it. A child gone has
/// none.
fn members_of_child(leaf: BorrowedFd<'_>, name: &OsStr) -> Members {
    use rustix::io::Errno;

    let mut tree = Tree::new();
    let node = tree.push(Tree::ROOT, name);
    let child = match step_fault(&tree, node, WalkStep::Open).and_then(|()| open_beneath(leaf, name)) {
        Ok(child) => child,
        Err(Errno::NOENT) => return Members::default(),
        Err(Errno::XDEV) => {
            return Members {
                behind_a_mount: true,
                ..Members::default()
            }
        }
        Err(e) => {
            return Members {
                unread: Some(e.into()),
                ..Members::default()
            }
        }
    };
    let (mut lines, unread) = match procs_of(&tree, node, child.as_fd()) {
        Ok(content) => (content.lines().map(str::to_owned).collect(), None),
        Err(e) if gone_io(&e) => (Vec::new(), None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let under = members_under(child.as_fd(), &Swept::default());
    lines.extend(under.lines);
    Members {
        lines,
        behind_a_mount: under.behind_a_mount,
        unread: unread.or(under.unread),
    }
}

/// When the leaf was seen drained, relative to the failed `rmdir`. Sets how processes are worded and
/// whether a look that names nothing lists the outside causes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Arrival {
    /// The `rmdir` was refused after the leaf was seen drained, or the child is proven never to have
    /// entered it: each process moved into it, and what refused it is another party's.
    MovedIn,
    /// The leaf was seen drained only since that `rmdir`: each process in it moved into it, but what
    /// refused the `rmdir` may have been the child's own.
    MovedInSince,
    /// The drain was not seen: the processes may be the child's own, as may what refused the `rmdir`.
    Unknown,
}

/// How a look for what holds a leaf ([`LeafDir::occupants`]) went.
pub(crate) enum OccupantsOutcome {
    /// The leaf is gone: nothing holds it, and it was not left behind.
    Gone,
    Found(Occupants),
}

/// What [`LeafDir::occupants`] found. It displays as the clause the report of a leaf left behind
/// carries.
pub(crate) struct Occupants {
    arrival: Arrival,
    /// Whether a mount is on the leaf.
    mounted: io::Result<bool>,
    /// The leaf's own `cgroup.procs`.
    procs: io::Result<Vec<ProcsLine>>,
    /// The leaf's child cgroups that could be listed.
    children: Vec<ChildCgroup>,
    /// Why they could not all be listed.
    unlisted: Option<io::Error>,
}

/// A child cgroup of a leaf, as [`LeafDir::occupants`] found it.
struct ChildCgroup {
    name: OsString,
    /// The `cgroup.procs` lines of it and of every cgroup under it.
    lines: Vec<ProcsLine>,
    /// Whether a mount is on it or on a cgroup under it, which hides what is there.
    behind_a_mount: bool,
    /// Why they could not all be read, but for a mount.
    unread: Option<io::Error>,
}

/// What `lines` of `cgroup.procs` name, a clause each: the pids together, a member that has no pid
/// here, and each line that is no pid. `say` words the clause of processes from their noun phrase
/// and whether they are several.
fn clauses(lines: &[ProcsLine], say: impl Fn(&str, bool) -> String) -> Vec<String> {
    let pids: Vec<String> = lines
        .iter()
        .filter_map(|line| match line {
            ProcsLine::Pid(pid) => Some(pid.to_string()),
            ProcsLine::Unseen | ProcsLine::NoPid(_) => None,
        })
        .collect();
    let mut clauses = Vec::new();
    match pids.as_slice() {
        [] => {}
        [pid] => clauses.push(say(&format!("process {pid}"), false)),
        pids => clauses.push(say(&format!("processes {}", pids.join(", ")), true)),
    }
    if lines.contains(&ProcsLine::Unseen) {
        clauses.push(say("a process in a pid namespace this one cannot see", false));
    }
    for line in lines {
        if let ProcsLine::NoPid(line) = line {
            clauses.push(format!("its cgroup.procs listed {line:?}, which is no pid"));
        }
    }
    clauses
}

impl ChildCgroup {
    /// The child's name, and in parentheses what is in or under it, if anything is to be said.
    fn clause(&self) -> String {
        let mut held = clauses(&self.lines, |who, _| format!("holding {who}"));
        if self.behind_a_mount {
            held.push("a mount is on it or under it".to_owned());
        }
        if let Some(e) = &self.unread {
            held.push(format!(
                "its processes could not all be read: {}",
                crate::error::Report(e)
            ));
        }
        if held.is_empty() {
            format!("{:?}", self.name)
        } else {
            format!("{:?} ({})", self.name, held.join(", "))
        }
    }
}

/// What can keep a leaf's `rmdir` answering `EBUSY`, listed where a look names none of it and what
/// refused is another party's ([`Arrival::MovedIn`]). cgroupfs refuses with `EBUSY` only while the
/// leaf holds a process or a child cgroup (`cgroup_destroy_locked`, kernel v6.12), and the VFS gives
/// the same errno, before cgroupfs is asked, for a directory something is mounted on.
pub(super) const LEFT_BEHIND_CAUSES: &str =
    "a process moved into it, a child cgroup made in it, or a mount on it or on a child \
     cgroup";

impl std::fmt::Display for Occupants {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut found = Vec::new();
        let mut unread = Vec::new();
        match &self.procs {
            Ok(lines) => {
                let (one, many) = match self.arrival {
                    Arrival::MovedIn | Arrival::MovedInSince => ("moved into it", "moved into it"),
                    Arrival::Unknown => ("is in it", "are in it"),
                };
                found.extend(clauses(lines, |who, several| {
                    format!("{who} {}", if several { many } else { one })
                }));
            }
            Err(e) => unread.push(format!(
                "its cgroup.procs could not be read ({})",
                crate::error::Report(e)
            )),
        }
        if !self.children.is_empty() {
            let names: Vec<String> = self.children.iter().map(ChildCgroup::clause).collect();
            let noun = if names.len() == 1 {
                "child cgroup"
            } else {
                "child cgroups"
            };
            found.push(format!("{noun} {} made in it", names.join(", ")));
        }
        if let Some(e) = &self.unlisted {
            unread.push(format!(
                "its child cgroups could not all be listed ({})",
                crate::error::Report(e)
            ));
        }
        match &self.mounted {
            Ok(true) => found.push("a mount is on it".to_owned()),
            Ok(false) => {}
            Err(e) => unread.push(format!(
                "a mount on it could not be looked for ({})",
                crate::error::Report(e)
            )),
        }

        let named = !found.is_empty();
        found.append(&mut unread);
        if found.is_empty() {
            f.write_str(
                "a look after it found no process, child cgroup or mount (what held it is gone since, or it has a \
                 mount that the directory cosca holds does not show, such as one made in a mount namespace entered \
                 after the leaf was made)",
            )?;
        } else {
            f.write_str(&found.join(", "))?;
        }
        if !named && matches!(self.arrival, Arrival::MovedIn) {
            write!(f, "; it was one of: {LEFT_BEHIND_CAUSES}")?;
        }
        Ok(())
    }
}
