//! The walk of a leaf's descendant cgroups, on real cgroups: the cgroup lane (the `cgroup` group,
//! as root). Each test makes a scratch cgroup under the lane's own, and removes what it made.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use super::{cgroup_id, find_descendant, procs_under, Swept, Walked};
use crate::containment::cgroup::fault::fail_walk_step;
use crate::containment::cgroup::WalkStep;
use crate::test_groups::{cgroup, pidfd_get_info, Group};

/// A cgroup under the lane's own, removed with every cgroup made under it when dropped. Removal is
/// by `rmdir` alone, deepest first: nothing is deleted through a mount.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(tag: &str) -> Scratch {
        let own = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let own = own
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))
            .expect("a unified line");
        let path = Path::new("/sys/fs/cgroup")
            .join(own)
            .join(format!("cosca-{}-{tag}", std::process::id()));
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("make {}: {e}", path.display()));
        Scratch(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// Make the cgroup `rel` under the scratch cgroup, and its parents.
    pub(crate) fn make(&self, rel: &str) -> PathBuf {
        let path = self.0.join(rel);
        std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("make {}: {e}", path.display()));
        path
    }

    /// The scratch cgroup, held as the walk holds a leaf.
    pub(crate) fn fd(&self) -> OwnedFd {
        open_path(&self.0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let mut dirs = Vec::new();
        let mut pending = vec![self.0.clone()];
        while let Some(dir) = pending.pop() {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                pending.extend(
                    entries
                        .flatten()
                        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                        .map(|e| e.path()),
                );
            }
            dirs.push(dir);
        }
        for dir in dirs.iter().rev() {
            if let Err(e) = std::fs::remove_dir(dir) {
                if e.kind() != std::io::ErrorKind::NotFound && !std::thread::panicking() {
                    panic!("remove the scratch cgroup {}: {e}", dir.display());
                }
            }
        }
    }
}

/// A chain of cgroups, one inside the next, made level by level through held descriptors, as a
/// path to its bottom may exceed `PATH_MAX`. Removes what is left of it, deepest first, when
/// dropped.
pub(crate) struct DeepTree {
    root: OwnedFd,
    names: Vec<String>,
    /// `levels[0]` is the chain's first cgroup.
    levels: Vec<OwnedFd>,
}

impl DeepTree {
    /// `depth` levels, each named `name`.
    pub(crate) fn new(root: &OwnedFd, name: &str, depth: usize) -> DeepTree {
        DeepTree::with_names(root, vec![name.to_owned(); depth])
    }

    /// One level for each of `names`, outermost first.
    pub(crate) fn with_names(root: &OwnedFd, names: Vec<String>) -> DeepTree {
        use rustix::fs::{Mode, OFlags};
        let mut tree = DeepTree {
            root: rustix::io::fcntl_dupfd_cloexec(root, 3).expect("dup the root"),
            names,
            levels: Vec::new(),
        };
        for name in &tree.names.clone() {
            let parent = tree.levels.last().unwrap_or(&tree.root);
            rustix::fs::mkdirat(parent, name.as_str(), Mode::from_raw_mode(0o777)).expect("make a level");
            let level = rustix::fs::openat(
                parent,
                name.as_str(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("hold a level");
            tree.levels.push(level);
        }
        tree
    }

    /// The deepest cgroup of the chain.
    pub(crate) fn bottom(&self) -> &OwnedFd {
        self.levels.last().expect("a chain with a level")
    }
}

impl Drop for DeepTree {
    fn drop(&mut self) {
        for i in (0..self.levels.len()).rev() {
            let parent = if i == 0 { &self.root } else { &self.levels[i - 1] };
            match rustix::fs::unlinkat(parent, self.names[i].as_str(), rustix::fs::AtFlags::REMOVEDIR) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) if std::thread::panicking() => eprintln!("remove a level of the chain: {e}"),
                Err(e) => panic!("remove a level of the chain: {e}"),
            }
        }
    }
}

pub(crate) fn open_path(path: &Path) -> OwnedFd {
    rustix::fs::open(
        path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

/// The cgroup id of the cgroup at `path`.
pub(crate) fn id_at(path: &Path) -> u64 {
    cgroup_id(open_path(path).as_fd()).unwrap_or_else(|e| panic!("the cgroup id of {}: {e}", path.display()))
}

/// A leaf's id is the cgroup id its members read through their pidfds (6.13 and later).
#[skuld::test]
fn cgroup_a_leaf_id_is_the_cgroup_id_its_members_read(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .expect("a unified line");
    let pidfd = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .expect("pidfd_open");
    let read = crate::containment::cgroup::pidfd_cgroup_id(&crate::identity::HostKernel, pidfd.as_fd())
        .expect("PIDFD_GET_INFO")
        .expect("the pidfd_get_info group promised a kernel that answers PIDFD_GET_INFO");
    assert_eq!(id_at(&Path::new("/sys/fs/cgroup").join(own)), read);
}

/// The walk finds a cgroup at any depth under its root, and neither the root itself nor a cgroup
/// elsewhere. It needs no recursion: a chain 200 deep is walked.
#[skuld::test]
fn cgroup_the_walk_finds_a_cgroup_at_any_depth_and_only_under_its_root(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-depth");
    let deep: String = ["d"; 200].join("/");
    let found = [scratch.make(&deep), scratch.make("wide/x"), scratch.path().join("wide")];
    let root = scratch.fd();
    for path in &found {
        assert!(
            matches!(find_descendant(root.as_fd(), id_at(path)), Walked::Found),
            "{}",
            path.display()
        );
    }
    let elsewhere = scratch.path().parent().expect("the lane's cgroup");
    for path in [scratch.path(), elsewhere] {
        let walked = find_descendant(root.as_fd(), id_at(path));
        assert!(matches!(walked, Walked::Absent), "{}: {walked:?}", path.display());
    }
}

/// A tree whose path to the bottom is longer than `PATH_MAX` is walked whole: the walk finds the
/// bottom, and answers `Absent` for a cgroup that is not there, never `Unknown`. It holds the
/// descriptors it held before the walk each time it is about to open a cgroup. Mutant: "a path past
/// `PATH_MAX` is opened in one piece".
#[skuld::test]
fn cgroup_the_walk_of_a_path_longer_than_path_max_finds_the_bottom(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-long");
    let root = scratch.fd();
    let chain = DeepTree::new(&root, &"n".repeat(200), 30);
    let bottom = cgroup_id(chain.bottom().as_fd()).expect("the bottom's id");
    let open_fds = || std::fs::read_dir("/proc/self/fd").expect("list fds").count();
    let before = open_fds();
    let counts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let _hook = crate::containment::cgroup::fault::set_before_walk_open({
        let counts = std::rc::Rc::clone(&counts);
        move |_| counts.borrow_mut().push(open_fds())
    });
    let walked = find_descendant(root.as_fd(), bottom);
    assert!(matches!(walked, Walked::Found), "{walked:?}");
    let walked = find_descendant(root.as_fd(), 1);
    assert!(matches!(walked, Walked::Absent), "{walked:?}");
    let counts = counts.borrow();
    assert_eq!(counts.len(), 31 + 31, "the walk visits every cgroup once");
    assert!(
        counts.iter().all(|&n| n == before),
        "{before} before the walk, then {counts:?}"
    );
}

/// A cgroup removed during the walk is skipped: what was under it is not found, and the rest is.
#[skuld::test]
fn cgroup_the_walk_skips_a_cgroup_removed_mid_walk(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-removed");
    let target = id_at(&scratch.make("kept/target"));
    let root = scratch.fd();
    // Removes `gone` as the walk is about to open it, and says whether it did.
    let removing = || {
        let under = scratch.make("gone/under");
        let id = id_at(&under);
        let gone = scratch.path().join("gone");
        let removed = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook = crate::containment::cgroup::fault::set_before_walk_open({
            let removed = std::rc::Rc::clone(&removed);
            move |path| {
                if path == Path::new("./gone") {
                    std::fs::remove_dir(gone.join("under")).expect("remove `gone/under` mid-walk");
                    std::fs::remove_dir(&gone).expect("remove `gone` mid-walk");
                    removed.set(true);
                }
            }
        });
        (hook, removed, id)
    };
    let (hook, removed, _) = removing();
    assert!(matches!(find_descendant(root.as_fd(), target), Walked::Found));
    assert!(
        removed.get(),
        "the walk reached `gone` before it found the target, and skipped it once removed"
    );
    drop(hook);
    let (_hook, removed, under) = removing();
    let walked = find_descendant(root.as_fd(), under);
    assert!(matches!(walked, Walked::Absent), "{walked:?}");
    assert!(removed.get(), "the walk reached `gone`, and skipped it once removed");
}

/// A listing of the cgroups under a root records the id of every cgroup it visits, however deep, in
/// the set it is given, and not the root's own. Mutant: only the cgroups whose `cgroup.procs` lists
/// a member are recorded.
#[skuld::test]
fn cgroup_a_listing_records_the_id_of_every_cgroup_it_visits(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("list-ids");
    let ids: Vec<_> = ["a", "a/b", "c"].map(|rel| id_at(&scratch.make(rel))).into();
    let known = Swept::default();

    let (lines, failure) = procs_under(scratch.fd().as_fd(), &known);

    assert!(failure.is_none(), "{failure:?}");
    assert_eq!(lines, Vec::<String>::new(), "no member");
    assert!(
        ids.iter().all(|&id| known.holds(id)),
        "every cgroup visited is recorded"
    );
    assert!(!known.holds(id_at(scratch.path())), "the root is not under itself");
}

/// A cgroup whose id read finds it gone is skipped with what is under it: it is no member's place,
/// and is not recorded. Mutant: a gone cgroup ends the listing, or its children are visited.
#[skuld::test]
fn cgroup_a_cgroup_gone_at_its_id_read_is_skipped_with_what_is_under_it(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("list-gone");
    let a = id_at(&scratch.make("a"));
    let under = id_at(&scratch.make("a/b"));
    let c = id_at(&scratch.make("c"));
    let known = Swept::default();
    let _gone = fail_walk_step("./a", WalkStep::Id, libc::ENOENT);

    let (_, failure) = procs_under(scratch.fd().as_fd(), &known);

    assert!(failure.is_none(), "{failure:?}");
    assert!(
        !known.holds(a) && !known.holds(under),
        "the gone cgroup and what is under it"
    );
    assert!(known.holds(c), "the listing went on");
}

/// A cgroup whose id cannot be read is left out of the set and fails nothing: what is under it is
/// listed and recorded. Mutant: an unreadable id ends the listing.
#[skuld::test]
fn cgroup_a_cgroup_whose_id_cannot_be_read_is_left_out_of_the_set_alone(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("list-unreadable");
    let a = id_at(&scratch.make("a"));
    let under = id_at(&scratch.make("a/b"));
    let known = Swept::default();
    let _refused = fail_walk_step("./a", WalkStep::Id, libc::EIO);

    let (_, failure) = procs_under(scratch.fd().as_fd(), &known);

    assert!(failure.is_none(), "{failure:?}");
    assert!(!known.holds(a), "an id that could not be read");
    assert!(known.holds(under), "what is under it is recorded");
}

/// A root removed before the walk lists anything leaves nothing listed, so nothing is known of the
/// cgroup sought: `Unknown`, never `Absent`. Mutant: "a gone root is skipped like any gone cgroup".
#[skuld::test]
fn cgroup_a_walk_of_a_removed_root_cannot_tell(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-gone-root");
    let root = scratch.fd();
    std::fs::remove_dir(scratch.path()).expect("remove the root");
    let walked = find_descendant(root.as_fd(), 1);
    assert!(matches!(walked, Walked::Unknown(_)), "{walked:?}");
}

/// The same for a root that goes at any step: nothing, or not everything, of it was listed.
/// Mutant: as above.
#[skuld::test]
fn cgroup_a_walk_of_a_root_gone_at_any_step_cannot_tell(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-gone-root-steps");
    scratch.make("under");
    let root = scratch.fd();
    let gone_at = [
        (WalkStep::Open, libc::ENOENT),
        (WalkStep::List, libc::ENOENT),
        (WalkStep::List, libc::ENODEV),
        (WalkStep::Entries, libc::ENOENT),
        (WalkStep::Entries, libc::ENODEV),
        (WalkStep::Alive, libc::ENOENT),
        (WalkStep::Alive, libc::ENODEV),
    ];
    for (step, errno) in gone_at {
        let _failing = fail_walk_step(".", step, errno);
        let walked = find_descendant(root.as_fd(), 1);
        assert!(matches!(walked, Walked::Unknown(_)), "{step:?} {errno}: {walked:?}");
    }
}

/// An `ENODEV` from the walk's open of a cgroup is no removal: `Unknown`, with its `errno`. Mutant:
/// "the open counts `ENODEV` as gone".
#[skuld::test]
fn cgroup_a_walk_open_that_answers_enodev_cannot_tell(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-open-enodev");
    scratch.make("a");
    let root = scratch.fd();
    let _failing = fail_walk_step("./a", WalkStep::Open, libc::ENODEV);
    match find_descendant(root.as_fd(), 1) {
        Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::ENODEV), "{e}"),
        other => panic!("{other:?}"),
    }
}

/// The same at the root of a member listing: an `ENODEV` from its open ends the listing with that
/// error, where a root that is gone lists nothing and fails nothing. Mutant: "the open counts
/// `ENODEV` as gone".
#[skuld::test]
fn cgroup_a_listing_whose_root_open_answers_enodev_fails(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("procs-open-enodev");
    let root = scratch.fd();
    let _failing = fail_walk_step(".", WalkStep::Open, libc::ENODEV);
    let (_, failure) = procs_under(root.as_fd(), &Swept::default());
    assert_eq!(failure.and_then(|e| e.raw_os_error()), Some(libc::ENODEV));
}

/// A refusal the walk cannot get past (`EACCES` from a cgroup this process may not read, or `EIO`)
/// at any step leaves a cgroup sought nowhere `Unknown`, never `Absent`, and the error keeps its
/// `errno`. The walk goes on past the refused cgroup: one sought elsewhere in the tree is `Found`.
/// Mutants: "the refusal is skipped like a removed cgroup"; "the error is rebuilt without its
/// `errno`"; "the walk ends at the refused cgroup".
#[skuld::test]
fn cgroup_a_walk_that_is_refused_cannot_tell(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-refused");
    scratch.make("a/b");
    let elsewhere = id_at(&scratch.make("z/target"));
    let root = scratch.fd();
    for step in [WalkStep::Open, WalkStep::Id, WalkStep::List, WalkStep::Entries] {
        for errno in [libc::EIO, libc::EACCES] {
            let _failing = fail_walk_step("./a", step, errno);
            let walked = find_descendant(root.as_fd(), 1);
            match walked {
                Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(errno), "{step:?} {errno}: {e}"),
                other => panic!("{step:?} {errno}: {other:?}"),
            }
            let walked = find_descendant(root.as_fd(), elsewhere);
            assert!(matches!(walked, Walked::Found), "{step:?} {errno}: {walked:?}");
        }
    }
}

/// A cgroup whose id cannot be read is still walked under: one sought under it is `Found`, and one
/// sought nowhere is `Unknown` with that `errno`. Mutant: "the walk passes over what is under a
/// cgroup whose id it cannot read".
#[skuld::test]
fn cgroup_a_walk_goes_under_a_cgroup_whose_id_it_cannot_read(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-id-refused");
    let under = id_at(&scratch.make("a/b"));
    let root = scratch.fd();
    let _refused = fail_walk_step("./a", WalkStep::Id, libc::EACCES);
    let walked = find_descendant(root.as_fd(), under);
    assert!(matches!(walked, Walked::Found), "{walked:?}");
    match find_descendant(root.as_fd(), 1) {
        Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{e}"),
        other => panic!("{other:?}"),
    }
}

/// A cgroup that is gone at a step after the walk's open of it (its id read, the open for its
/// listing, its `getdents`) is skipped, as one gone at the open is: the rest of the tree is still
/// searched. Mutant: "a gone cgroup after the open is an error".
#[skuld::test]
fn cgroup_a_walk_skips_a_cgroup_gone_after_its_open(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-gone-late");
    scratch.make("a");
    let target = id_at(&scratch.make("z/target"));
    let root = scratch.fd();
    for step in [WalkStep::Id, WalkStep::List, WalkStep::Entries] {
        for errno in [libc::ENODEV, libc::ENOENT] {
            let _failing = fail_walk_step("./a", step, errno);
            let walked = find_descendant(root.as_fd(), target);
            assert!(matches!(walked, Walked::Found), "{step:?} {errno}: {walked:?}");
            let walked = find_descendant(root.as_fd(), 1);
            assert!(matches!(walked, Walked::Absent), "{step:?} {errno}: {walked:?}");
        }
    }
}

/// The walk holds no descriptor from one cgroup to the next, however wide or deep the tree: each
/// time it is about to open a cgroup, this process holds the descriptors it held before the walk.
#[skuld::test]
fn cgroup_the_walk_holds_no_descriptor_between_cgroups(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-fds");
    for i in 0..20 {
        scratch.make(&format!("w{i}/{}", ["d"; 10].join("/")));
    }
    let root = scratch.fd();
    let open_fds = || std::fs::read_dir("/proc/self/fd").expect("list fds").count();
    let before = open_fds();
    let counts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let _hook = crate::containment::cgroup::fault::set_before_walk_open({
        let counts = std::rc::Rc::clone(&counts);
        move |_| counts.borrow_mut().push(open_fds())
    });
    let walked = find_descendant(root.as_fd(), 0);
    assert!(matches!(walked, Walked::Absent), "{walked:?}");
    let counts = counts.borrow();
    assert_eq!(counts.len(), 1 + 20 * 11, "the walk visits every cgroup once");
    assert!(
        counts.iter().all(|&n| n == before),
        "{before} before the walk, then {counts:?}"
    );
}

/// A walk that fails at a later entry of a listing than the first still visits the cgroups queued
/// from the entries before it: one sought under them is `Found`. One sought nowhere is `Unknown`, not
/// `Absent`. A listing of the same walk shows the fault fires at that entry: the first-listed
/// cgroup's `x` is reached, the other's is not. Mutants: "a failure after entries were queued ends
/// the walk"; "it is dropped"; "the fault fires past the last entry or never".
#[skuld::test]
fn cgroup_a_walk_that_fails_after_entries_were_queued_visits_them(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::fail_walk_step_after;
    let scratch = Scratch::new("walk-late-entry");
    let ids = [id_at(&scratch.make("a/x")), id_at(&scratch.make("b/x"))];
    let root = scratch.fd();
    // The walk's `getdents` gives `.`, `..`, then the root's entries in the order `read_dir` lists
    // them. The entry of whichever of `a` and `b` is listed second is the one to fail, so the one
    // listed first was queued and the other never is.
    let names: Vec<_> = std::fs::read_dir(scratch.path())
        .expect("list the root")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    let is_ab = |n: &std::ffi::OsString| n == "a" || n == "b";
    let first = names.iter().position(is_ab).expect("`a` or `b` is listed");
    let second = names.iter().rposition(is_ab).expect("`a` and `b` are listed");
    assert_ne!(first, second, "{names:?}");
    let (queued, unqueued) = if names[first] == "b" {
        (ids[1], ids[0])
    } else {
        (ids[0], ids[1])
    };
    // The countdown of the fault is used up by one walk, so each walk is under a guard of its own.
    let arm = || fail_walk_step_after(".", WalkStep::Entries, libc::EIO, second + 2);

    let known = Swept::default();
    let (_, failure) = {
        let _failing = arm();
        procs_under(root.as_fd(), &known)
    };
    let failure = failure.expect("the root's listing failed");
    assert_eq!(failure.raw_os_error(), Some(libc::EIO), "{names:?}: {failure}");
    assert!(
        known.holds(queued),
        "{names:?}: the entry before the failure was walked"
    );
    assert!(
        !known.holds(unqueued),
        "{names:?}: the entry at the failure was never queued"
    );

    let walked = {
        let _failing = arm();
        find_descendant(root.as_fd(), queued)
    };
    assert!(matches!(walked, Walked::Found), "{names:?}: {walked:?}");
    let _failing = arm();
    match find_descendant(root.as_fd(), 1) {
        Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::EIO), "{e}"),
        other => panic!("{other:?}"),
    }
}

/// An entry of a listing whose type cannot be told (its `statat` fails) is passed over and the walk
/// goes on: a later sibling's cgroup is `Found`, and one under the entry, or nowhere, is `Unknown`
/// with that `errno`. The failure is said at debug, naming the cgroup listed. Mutants: "an entry
/// whose type cannot be told ends the walk"; "its failure is dropped"; "it is kept unsaid".
#[skuld::test]
fn cgroup_a_walk_passes_over_an_entry_whose_type_it_cannot_tell(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let scratch = Scratch::new("walk-is-dir");
    let ids = [id_at(&scratch.make("isdir-p/a/x")), id_at(&scratch.make("isdir-p/b/x"))];
    let root = scratch.fd();
    // The walk lists `isdir-p` in `read_dir`'s order: the first of `a` and `b` fails, and the other
    // is the later sibling.
    let names: Vec<_> = std::fs::read_dir(scratch.path().join("isdir-p"))
        .expect("list `isdir-p`")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    let first = names
        .iter()
        .find(|n| *n == "a" || *n == "b")
        .expect("`a` or `b` is listed")
        .to_string_lossy()
        .into_owned();
    let (failed, later) = if first == "a" {
        (ids[0], ids[1])
    } else {
        (ids[1], ids[0])
    };
    let at = format!("./isdir-p/{first}");
    let arm = || fail_walk_step(&at, WalkStep::IsDir, libc::EIO);

    let mark = crate::log_capture::mark();
    let walked = {
        let _failing = arm();
        find_descendant(root.as_fd(), later)
    };
    assert!(matches!(walked, Walked::Found), "{names:?}: {walked:?}");
    assert_eq!(
        crate::log_capture::levels_since(mark, "cgroup v2: ./isdir-p:"),
        vec![log::Level::Debug],
        "{names:?}"
    );
    for sought in [failed, 1] {
        let _failing = arm();
        match find_descendant(root.as_fd(), sought) {
            Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::EIO), "{names:?}: {e}"),
            other => panic!("{names:?}: {other:?}"),
        }
    }
}

/// A cgroup that is not threaded and whose `cgroup.procs` answers `EOPNOTSUPP` is not listed: the
/// listing fails with that `errno`, and still goes under it. Mutant: "any `EOPNOTSUPP` is an empty
/// listing".
#[skuld::test]
fn cgroup_a_listing_fails_at_a_domain_cgroup_whose_procs_answer_eopnotsupp(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("procs-eopnotsupp");
    let under = id_at(&scratch.make("a/b"));
    let root = scratch.fd();
    let known = Swept::default();
    let (_, failure) = {
        let _failing = fail_walk_step("./a", WalkStep::Procs, libc::EOPNOTSUPP);
        procs_under(root.as_fd(), &known)
    };
    let failure = failure.expect("`a` was not listed");
    assert_eq!(failure.raw_os_error(), Some(libc::EOPNOTSUPP), "{failure}");
    assert!(known.holds(under), "the listing went under `a`");
}

/// A threaded cgroup whose `cgroup.type` cannot be read fails the listing with its `cgroup.procs`'
/// `EOPNOTSUPP`, not with the `cgroup.type` read's error. The read fails for real: `t`'s write-only
/// `cgroup.kill` is bind-mounted over its `cgroup.type`, whose read then fails.
/// Mutant: "the `cgroup.type` read's error replaces the `cgroup.procs` one".
#[skuld::test]
fn cgroup_a_listing_whose_type_read_fails_answers_the_procs_error(#[fixture(cgroup)] _group: &Group) {
    let failure = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                enter_private_mount_ns();
                let scratch = Scratch::new("type-read-fails");
                let threaded = scratch.make("t");
                std::fs::write(threaded.join("cgroup.type"), "threaded").expect("make `t` threaded");
                let kind = rustix::fs::open(
                    threaded.join("cgroup.type"),
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .expect("hold `t`'s cgroup.type");
                let root = scratch.fd();
                let _unreadable = BindOver::new(&threaded.join("cgroup.kill"), &kind);
                procs_under(root.as_fd(), &Swept::default()).1
            })
            .join()
            .expect("the listing thread")
    });
    let failure = failure.expect("`t` was not listed");
    assert_eq!(failure.raw_os_error(), Some(libc::EOPNOTSUPP), "{failure}");
}

/// A threaded cgroup removed between its `cgroup.procs` read and its `cgroup.type` read is gone, so
/// the listing skips it and fails nothing. The `cgroup.procs` read answers `EOPNOTSUPP` for real;
/// the `cgroup.type` read answers what a removed cgroup does, which a test cannot time.
/// Mutant: "a `cgroup.type` read that finds the cgroup gone answers the `cgroup.procs` error".
#[skuld::test]
fn cgroup_a_listing_skips_a_threaded_cgroup_whose_type_read_finds_it_gone(#[fixture(cgroup)] _group: &Group) {
    for errno in [libc::ENOENT, libc::ENODEV] {
        let scratch = Scratch::new("type-read-gone");
        let threaded = scratch.make("t");
        std::fs::write(threaded.join("cgroup.type"), "threaded").expect("make `t` threaded");
        let root = scratch.fd();
        let (_, failure) = {
            let _failing = fail_walk_step("./t", WalkStep::Type, errno);
            procs_under(root.as_fd(), &Swept::default())
        };
        assert!(failure.is_none(), "errno {errno}: {failure:?}");
    }
}

/// A cgroup behind a mount cannot be listed, so a walk that meets one cannot tell what is under
/// it: it answers `Unknown`, never `Absent`, whether the cgroup sought is behind the mount or
/// nowhere. The walking thread has its own mount namespace, the mount's, in which it holds the
/// leaf, as a process holds its leaves in its own; the mount is gone with the thread.
#[skuld::test]
fn cgroup_the_walk_cannot_tell_behind_a_mount(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("walk-mount");
    let hidden = id_at(&scratch.make("sub/x"));
    let elsewhere = id_at(scratch.path().parent().expect("the lane's cgroup"));
    let sub = scratch.path().join("sub");
    let walked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                enter_private_mount_ns();
                let root = scratch.fd();
                let _mounted = TmpfsOver::new(&sub);
                [hidden, elsewhere].map(|id| find_descendant(root.as_fd(), id))
            })
            .join()
            .expect("the walking thread")
    });
    for walked in walked {
        match walked {
            Walked::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::EXDEV), "{e}"),
            other => panic!("{other:?}"),
        }
    }
    let root = scratch.fd();
    assert!(matches!(find_descendant(root.as_fd(), hidden), Walked::Found));
}

/// A member listing that meets a cgroup behind a mount fails with `EXDEV`.
///
/// Mutant: the mount is dropped, and the listing passes for a whole one.
#[skuld::test]
fn cgroup_a_listing_that_meets_a_mount_fails_with_exdev(#[fixture(cgroup)] _group: &Group) {
    let scratch = Scratch::new("procs-mount");
    let sub = scratch.make("sub");
    let failure = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                enter_private_mount_ns();
                let root = scratch.fd();
                let _mounted = TmpfsOver::new(&sub);
                procs_under(root.as_fd(), &Swept::default()).1
            })
            .join()
            .expect("the listing thread")
    });
    assert_eq!(failure.and_then(|e| e.raw_os_error()), Some(libc::EXDEV));
}

/// Give this thread its own private mount namespace: a mount made in it stays in it, and goes with
/// the thread.
pub(crate) fn enter_private_mount_ns() {
    let root = std::ffi::CString::new("/").expect("no NUL");
    // SAFETY: plain syscalls on a valid NUL-terminated string. `unshare` gives this thread alone a
    // mount namespace; making it private keeps what is mounted in it there.
    unsafe {
        assert_eq!(
            libc::unshare(libc::CLONE_NEWNS),
            0,
            "unshare: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null()
            ),
            0,
            "make / private: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A tmpfs mounted over a directory, unmounted when dropped. Made only in a thread that called
/// [`enter_private_mount_ns`]. A failed unmount panics: nothing is removed through a mount.
pub(crate) struct TmpfsOver(std::ffi::CString);

impl TmpfsOver {
    pub(crate) fn new(target: &Path) -> TmpfsOver {
        let target = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).expect("no NUL");
        // SAFETY: `mount` on valid NUL-terminated strings.
        let rc = unsafe {
            libc::mount(
                c"none".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(
            rc,
            0,
            "mount a tmpfs over the cgroup: {}",
            std::io::Error::last_os_error()
        );
        TmpfsOver(target)
    }
}

impl Drop for TmpfsOver {
    fn drop(&mut self) {
        // SAFETY: `umount2` on a valid NUL-terminated string.
        let rc = unsafe { libc::umount2(self.0.as_ptr(), 0) };
        assert_eq!(rc, 0, "unmount the tmpfs: {}", std::io::Error::last_os_error());
    }
}

/// `source` bind-mounted over the directory or file `target` is held on, unmounted when dropped,
/// while `target` is still held. Made only in a thread that called [`enter_private_mount_ns`]. A
/// failed unmount panics: nothing is removed through a mount.
pub(crate) struct BindOver(std::ffi::CString);

impl BindOver {
    pub(crate) fn new(source: &Path, target: &OwnedFd) -> BindOver {
        let source = std::ffi::CString::new(source.as_os_str().as_encoded_bytes()).expect("no NUL");
        let target = std::ffi::CString::new(super::fd_path(target.as_fd())).expect("no NUL");
        // SAFETY: `mount` on valid NUL-terminated strings.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0, "bind over the cgroup: {}", std::io::Error::last_os_error());
        BindOver(target)
    }
}

impl Drop for BindOver {
    fn drop(&mut self) {
        // SAFETY: `umount2` on a valid NUL-terminated string.
        let rc = unsafe { libc::umount2(self.0.as_ptr(), 0) };
        assert_eq!(rc, 0, "unmount the bind: {}", std::io::Error::last_os_error());
    }
}
