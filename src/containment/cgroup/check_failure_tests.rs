//! The one classifier of a placement check's failure ([`refusal`]): a host that cannot place a task
//! (`Unsupported`, no leaf) against a check that did not answer (`Io`, the spawn fails), for every
//! failure the check can meet, Root and Front alike.

use std::io;

use super::{
    concluded, confirmed, front_placement, own_view, read_cgroup, refusal, CheckFailure, InfoAnswer, OwnStep, ProbeEnd,
    ProbeRead, SetupStep, TaskKind, Unplaced, Unreadable, ABANDONED, PASSING, REFUSING, SELF_RAISED_SIGNALS,
};
use crate::identity::{
    proc_view_with, spawn_kernel, FakeKernel, HostKernel, ProcDir, ProcOpenFailure, ProcView, Support,
};

/// What a check's failure says of the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    HostCannot,
    Failed,
}

use Class::{Failed, HostCannot};

/// The class `refusal` gives, checked to carry the error its class promises.
fn class_of(kind: TaskKind, why: Unplaced) -> Class {
    match refusal(kind, why) {
        CheckFailure::HostCannot(crate::error::Error::Unsupported { .. }) => HostCannot,
        CheckFailure::Failed(crate::error::Error::Io(_)) => Failed,
        other => panic!("{kind:?}: a class with another error: {other:?}"),
    }
}

/// Each step of the check's own.
const OWN_STEPS: [OwnStep; 4] = [
    OwnStep::OpenPidfd,
    OwnStep::MovePidfd,
    OwnStep::ForkProbe,
    OwnStep::EndProbe,
];

/// A failure, made anew for each kind it is classed for.
type Failure = Box<dyn Fn() -> Unplaced>;

/// A named [`Failure`].
type Row = (String, Failure);

/// Every step of the check's own, the leaf's id included, failing with `e`.
fn own_steps_failing(e: impl Fn() -> io::Error + Clone + 'static) -> Vec<Row> {
    let mut rows: Vec<Row> = OWN_STEPS
        .into_iter()
        .map(|step| {
            let e = e.clone();
            let why: Failure = Box::new(move || Unplaced::Unasked(step, e()));
            (format!("{step:?}"), why)
        })
        .collect();
    rows.push(("leaf id".to_owned(), Box::new(move || Unplaced::LeafId(e()))));
    rows
}

/// The failure of a probe whose child reported its descriptor setup failing at `step` with `errno`.
fn setup_failing(step: SetupStep, errno: i32) -> Unplaced {
    let why = concluded(ProbeRead::SetupFailed(step, errno), ProbeEnd::Exit(ABANDONED))
        .expect_err("a failed setup gives no verdict");
    Unplaced::Proc(InfoAnswer::Absent, why)
}

/// The classes `rows` get, Root and Front, that are not `expected`, one line each.
fn misclassed(rows: &[Row], expected: Class) -> Vec<String> {
    rows.iter()
        .flat_map(|(name, why)| {
            [TaskKind::Root, TaskKind::Front].into_iter().filter_map(move |kind| {
                let got = class_of(kind, why());
                (got != expected).then(|| format!("{name} ({kind:?}): {got:?}, expected {expected:?}"))
            })
        })
        .collect()
}

/// The failure a `/proc` view leaves the check with.
fn viewed(view: ProcView) -> Unplaced {
    Unplaced::Proc(
        InfoAnswer::Absent,
        own_view(view).expect_err("a view that cannot be read by"),
    )
}

/// The view a `/proc` that could not be opened as `failure` leaves.
fn unopened(failure: ProcOpenFailure) -> Unplaced {
    viewed(ProcView::Unassessable(failure.into()))
}

/// The view `kernel`'s answers leave.
fn view_over(kernel: FakeKernel<'_>) -> Unplaced {
    viewed(proc_view_with(&kernel))
}

/// A kernel whose `self/status` has no `NSpid` line, whose own pid namespace link is one, and whose
/// pid 1's link read answers `errno`: the cross-check by pid 1.
fn pid1_link_failing(errno: i32) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .on_read("self/status", Ok(b"Name:\tcheck\n"))
        .on_read("thread-self/ns/pid", Ok(b"pid:[4026531836]"))
        .on_read("1/ns/pid", Err(errno))
}

/// The failure of the cgroup read of a task through `kernel`.
fn cgroup_read_over(kernel: FakeKernel<'static>) -> Unplaced {
    const PID: u32 = 4242;
    let dir = ProcDir::open().expect("this test's /proc");
    let why = read_cgroup(&spawn_kernel(kernel), &dir, PID).expect_err("a stated failure");
    Unplaced::Proc(InfoAnswer::Absent, why)
}

/// The failure of a probe whose child's pidfd peek was answered `errno`.
fn peeked_failing(errno: i32) -> Unplaced {
    match confirmed(
        Ok(()),
        Err(crate::error::Error::Io(io::Error::from_raw_os_error(errno))),
    ) {
        ProbeRead::Answer(Err(why)) => Unplaced::Proc(InfoAnswer::Absent, why),
        _ => panic!("a peek that failed is the probe's failure"),
    }
}

/// The failure of a probe whose child had gone before its report, and then `end`ed as given.
fn gone_then(end: ProbeEnd) -> Unplaced {
    let why = concluded(ProbeRead::Gone("the probe's child died before it was ready"), end)
        .expect_err("a child that was gone gives no verdict");
    Unplaced::Proc(InfoAnswer::Absent, why)
}

fn cgroup_failing(errno: i32) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel).on_read("4242/cgroup", Err(errno))
}

/// Every failure a Root or a Front check meets before or in its `/proc` read, and its class.
///
/// Mutant: any one row's class flipped in the classifier (a view that cannot be established is read as
/// one class whatever its errno, or a refused `fstatfs` fails the spawn).
#[skuld::test]
fn a_check_failure_is_the_hosts_unless_it_is_a_passing_one() {
    type TableRow = (&'static str, fn() -> Unplaced, Class);
    let rows: [TableRow; 33] = [
        // The check's own steps; the tests below the table have every errno.
        (
            "leaf id EACCES (a policy)",
            || Unplaced::LeafId(io::Error::from_raw_os_error(libc::EACCES)),
            HostCannot,
        ),
        (
            "leaf id not a cgroup's handle",
            || Unplaced::LeafId(io::Error::new(io::ErrorKind::InvalidData, "not a cgroup's file handle")),
            HostCannot,
        ),
        (
            "leaf id ENOMEM",
            || Unplaced::LeafId(io::Error::from_raw_os_error(libc::ENOMEM)),
            Failed,
        ),
        (
            "unasked EPERM (a filter refused the fork or the socket)",
            || Unplaced::Unasked(OwnStep::ForkProbe, io::Error::from_raw_os_error(libc::EPERM)),
            HostCannot,
        ),
        (
            "probe's protocol failed with no errno",
            || Unplaced::Proc(InfoAnswer::Absent, Unreadable::Probe(io::Error::other("probe"))),
            HostCannot,
        ),
        (
            "probe's pidfd peek EPERM (a policy)",
            || peeked_failing(libc::EPERM),
            HostCannot,
        ),
        (
            "probe's child status lost to another reaper",
            || gone_then(ProbeEnd::Elsewhere),
            HostCannot,
        ),
        (
            "probe's child exited ABANDONED with no report",
            || gone_then(ProbeEnd::Exit(ABANDONED)),
            HostCannot,
        ),
        (
            "cgroup not UTF-8",
            || cgroup_read_over(FakeKernel::over(&HostKernel).on_read("4242/cgroup", Ok(b"0::/\xff\n"))),
            HostCannot,
        ),
        // `ProcView`.
        ("diverged view", || viewed(ProcView::Diverged), HostCannot),
        // `ProcOpenFailure`, `/proc` itself.
        (
            "/proc openat2 refused",
            || unopened(ProcOpenFailure::opening(rustix::io::Errno::NOSYS)),
            HostCannot,
        ),
        (
            "/proc openat2 ENOENT (none mounted)",
            || unopened(ProcOpenFailure::opening(rustix::io::Errno::NOENT)),
            HostCannot,
        ),
        (
            "/proc openat2 EACCES (an LSM)",
            || unopened(ProcOpenFailure::opening(rustix::io::Errno::ACCESS)),
            HostCannot,
        ),
        (
            "/proc fstatfs EPERM (seccomp)",
            || unopened(ProcOpenFailure::Check(io::Error::from_raw_os_error(libc::EPERM))),
            HostCannot,
        ),
        (
            "/proc fstatfs EIO",
            || unopened(ProcOpenFailure::Check(io::Error::from_raw_os_error(libc::EIO))),
            Failed,
        ),
        (
            "/proc not procfs",
            || unopened(ProcOpenFailure::NotProcfs { f_type: 0x0102_1994 }),
            HostCannot,
        ),
        (
            "/proc not procfs's root",
            || unopened(ProcOpenFailure::NotRoot { ino: 2 }),
            HostCannot,
        ),
        // `OwnUnreadable`, `self/status`.
        (
            "self/status refused",
            || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Err(libc::ENOSYS))),
            HostCannot,
        ),
        (
            "self/status open EMFILE",
            || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Err(libc::EMFILE))),
            Failed,
        ),
        (
            "self/status open EACCES",
            || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Err(libc::EACCES))),
            HostCannot,
        ),
        (
            "self/status read EIO",
            || view_over(FakeKernel::over(&HostKernel).on_read_failing_after_open("self/status", libc::EIO)),
            Failed,
        ),
        (
            "self/status not UTF-8",
            || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Ok(b"NSpid:\t\xff\n"))),
            HostCannot,
        ),
        (
            "self/status empty NSpid",
            || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Ok(b"NSpid:\n"))),
            HostCannot,
        ),
        // Pid 1's link, by the pid-file rule.
        (
            "1/ns/pid hidden",
            || view_over(pid1_link_failing(libc::ENOENT)),
            HostCannot,
        ),
        (
            "1/ns/pid refused",
            || view_over(pid1_link_failing(libc::ENOSYS)),
            HostCannot,
        ),
        ("1/ns/pid EMFILE", || view_over(pid1_link_failing(libc::EMFILE)), Failed),
        // The cgroup read, by the pid-file rule.
        (
            "cgroup hidden",
            || cgroup_read_over(cgroup_failing(libc::ENOENT)),
            HostCannot,
        ),
        (
            "cgroup refused",
            || cgroup_read_over(cgroup_failing(libc::ENODEV)),
            HostCannot,
        ),
        (
            "cgroup exited",
            || cgroup_read_over(cgroup_failing(libc::ESRCH)),
            HostCannot,
        ),
        (
            "cgroup open EMFILE",
            || cgroup_read_over(cgroup_failing(libc::EMFILE)),
            Failed,
        ),
        (
            "cgroup read EIO",
            || cgroup_read_over(FakeKernel::over(&HostKernel).on_read_failing_after_open("4242/cgroup", libc::EIO)),
            Failed,
        ),
        (
            "cgroup beyond a mount (EXDEV)",
            || cgroup_read_over(cgroup_failing(libc::EXDEV)),
            HostCannot,
        ),
        (
            "cgroup EPERM, self/stat re-check EIO",
            || cgroup_read_over(cgroup_failing(libc::EPERM).on_read_failing_after_open("self/stat", libc::EIO)),
            Failed,
        ),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .flat_map(|&(name, why, expected)| {
            [TaskKind::Root, TaskKind::Front].into_iter().filter_map(move |kind| {
                let got = class_of(kind, why());
                (got != expected).then(|| format!("{name} ({kind:?}): {got:?}, expected {expected:?}"))
            })
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The probe child's descriptor setup, which only a Front check runs, by the same rule: its open of
/// its `/proc/self/fd`, and the walk of it where `close_range` is refused.
///
/// Mutant: a setup failure is `Io` whatever its errno.
#[skuld::test]
fn a_probe_childs_setup_failure_is_the_hosts_unless_it_is_a_passing_one() {
    let without_pidfd_info = || spawn_kernel(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let class = |result: Result<(), CheckFailure>| match result {
        Err(CheckFailure::HostCannot(_)) => HostCannot,
        Err(CheckFailure::Failed(_)) => Failed,
        Ok(()) => panic!("placed"),
    };
    let opened = |errno| {
        let _failing = super::super::fault::fail_probe_setup(super::SetupStep::OpenFdDir, errno);
        class(front_placement(&without_pidfd_info(), || Ok(1), TaskKind::Front))
    };
    let walked = |errno| {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None);
                    crate::test_seccomp::deny_getdents64_on_this_thread(errno);
                    class(front_placement(&without_pidfd_info(), || Ok(1), TaskKind::Front))
                })
                .join()
                .expect("the filtered thread")
        })
    };
    let got = [
        ("open EMFILE", opened(libc::EMFILE), Failed),
        ("open EACCES", opened(libc::EACCES), HostCannot),
        ("walk EIO", walked(libc::EIO), Failed),
        ("walk EPERM", walked(libc::EPERM), HostCannot),
    ];
    let wrong: Vec<String> = got
        .iter()
        .filter(|(_, got, expected)| got != expected)
        .map(|(name, got, expected)| format!("{name}: {got:?}, expected {expected:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A probe's child that ended by a signal before it reported: one it raised on itself (a fault, a
/// seccomp kill action, its own `abort`) is the host's, as the same child meets it again; one from
/// outside fails the check.
///
/// Mutant: a member taken out of, or another signal put into, `SELF_RAISED_SIGNALS`.
#[skuld::test]
fn a_probe_child_ended_by_a_signal_is_the_hosts_only_if_it_raised_it_itself() {
    let ended_by = |signals: &[i32]| -> Vec<Row> {
        signals
            .iter()
            .map(|&signo| {
                let why: Failure = Box::new(move || gone_then(ProbeEnd::Signal(signo)));
                (format!("signal {signo}"), why)
            })
            .collect()
    };
    let external = [
        libc::SIGKILL,
        libc::SIGTERM,
        libc::SIGPIPE,
        libc::SIGQUIT,
        libc::SIGINT,
        libc::SIGHUP,
    ];
    let mut wrong = misclassed(&ended_by(&SELF_RAISED_SIGNALS), HostCannot);
    wrong.extend(misclassed(&ended_by(&external), Failed));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every passing errno fails the check, through every failure that a passing errno can carry: the
/// check's own steps, the leaf's id, the `/proc` view, the cgroup read, the probe child's setup and its
/// pidfd peek.
///
/// Mutant: an errno taken out of `PASSING`, or one failure's passing guard dropped.
#[skuld::test]
fn every_passing_errno_fails_the_check_wherever_it_is_met() {
    let mut rows: Vec<Row> = Vec::new();
    for code in PASSING {
        rows.extend(
            own_steps_failing(move || io::Error::from_raw_os_error(code))
                .into_iter()
                .map(|(name, why)| (format!("{name} {code}"), why)),
        );
        let proc_failures: [(&str, Failure); 6] = [
            (
                "/proc openat2",
                Box::new(move || unopened(ProcOpenFailure::opening(rustix::io::Errno::from_raw_os_error(code)))),
            ),
            (
                "self/status open",
                Box::new(move || view_over(FakeKernel::over(&HostKernel).on_read("self/status", Err(code)))),
            ),
            ("cgroup open", Box::new(move || cgroup_read_over(cgroup_failing(code)))),
            (
                "probe setup open",
                Box::new(move || setup_failing(SetupStep::OpenFdDir, code)),
            ),
            (
                "probe setup walk",
                Box::new(move || setup_failing(SetupStep::Walk, code)),
            ),
            ("probe pidfd peek", Box::new(move || peeked_failing(code))),
        ];
        rows.extend(
            proc_failures
                .into_iter()
                .map(|(name, why)| (format!("{name} {code}"), why)),
        );
    }
    let wrong = misclassed(&rows, Failed);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A step of the check's own, the leaf's id included, refused by a policy or a kernel without the
/// call is the host's.
///
/// Mutant: one of `REFUSING` taken out (its errno is then a failed check).
#[skuld::test]
fn a_refused_own_step_is_the_hosts() {
    let mut rows: Vec<Row> = Vec::new();
    for code in REFUSING {
        rows.extend(
            own_steps_failing(move || io::Error::from_raw_os_error(code))
                .into_iter()
                .map(|(name, why)| (format!("{name} {code}"), why)),
        );
    }
    let wrong = misclassed(&rows, HostCannot);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A step of the check's own, the leaf's id included, that answers an errno neither a shortage nor a
/// policy gives fails the check, in a debug build as in a release one: cosca cannot tell its own broken
/// argument from a host state by the errno alone (`EINVAL` is both a stray descriptor and
/// `RLIMIT_NOFILE` of 3 or less; `EOVERFLOW`, `ESTALE` and `ENOENT` are a filesystem's).
///
/// Mutant: such an errno asserts, or is classed as the host's.
#[skuld::test]
fn an_own_step_failing_outside_passing_and_refusing_fails_the_check() {
    let mut rows: Vec<Row> = Vec::new();
    for code in [
        libc::EBADF,
        libc::EINVAL,
        libc::ECHILD,
        libc::EOVERFLOW,
        libc::ESTALE,
        libc::ENOENT,
    ] {
        rows.extend(
            own_steps_failing(move || io::Error::from_raw_os_error(code))
                .into_iter()
                .map(|(name, why)| (format!("{name} {code}"), why)),
        );
    }
    let wrong = misclassed(&rows, Failed);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
