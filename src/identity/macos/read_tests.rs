//! The one by-pid read: a unique id, the flavor-13 record, the unique id again. The kernels with no
//! host behind them (`FakeKernel::new`) panic on a read no row states: a flavor-3 or sysctl read the
//! identity does not make.

use std::time::{Duration, SystemTime};

use crate::identity::{
    short_info, Candidate, Existence, FakeKernel, GroupRead, HostKernel, Liveness, ProcessId, ReadErr, Resolved,
    UniqInfo, UniqRead, PROC_FLAG_INEXIT,
};

/// The pid the rows are stated for. No process is asked.
const PID: u32 = 4242;

fn unique(unique_id: u64) -> UniqRead {
    UniqRead::Found(UniqInfo {
        unique_id,
        id_version: 1,
    })
}

/// Another user's process: flavor 3 refuses it (`CHECK_SAME_USER`) and the sysctl has no row, while
/// flavors 17 and 13 answer. Its key, its parent and its liveness are read from those two.
///
/// Mutants: the key is the flavor-3 start time (refused: `Unknown`); a read falls back to the sysctl
/// (no row: the read panics); the parent is not the flavor-13 record's.
#[skuld::test]
fn another_users_process_reads_its_key_parent_and_liveness_from_flavors_17_and_13() {
    let record = short_info(7, libc::SRUN);
    let kernel = FakeKernel::new()
        .on_every_bsd_info_failing(PID, ReadErr::Refused(libc::EPERM))
        .on_record(PID, 100, record)
        .on_record(PID, 100, record)
        .on_record(PID, 100, record);
    assert_eq!(
        ProcessId::of_with(&kernel, PID).0,
        Resolved::Found(ProcessId::from_parts(PID, 100))
    );
    assert_eq!(super::ppid_of(&kernel, PID).0, Resolved::Found(7));
    assert_eq!(ProcessId::from_parts(PID, 100).is_alive_with(&kernel), Liveness::Alive);
    assert!(kernel.all_rows_taken());
}

/// launchd (pid 1) is another user's process: it has an identity, its parent is the kernel (`0`), it
/// is alive, and it has no creation time, which the kernel shows only to its own user.
///
/// Mutants: the identity or the parent is read from flavor 3; `created_at` answers for a process
/// whose start time was not read.
#[skuld::test]
fn launchd_another_users_process_reads_with_no_creation_time() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "root reads every process's flavor 3, so this test means something only without it"
    );
    let id = ProcessId::of(1).found().expect("launchd has an identity");
    assert_eq!(super::ppid_of(&HostKernel, 1).0, Resolved::Found(0));
    assert_eq!(id.is_alive(), Liveness::Alive);
    assert_eq!(id.created_at(), None);
}

/// A pid whose holder changes between the two unique-id reads is `Gone` for the process the first
/// read found, whatever the record between them said: to the liveness and the exit read, which ask
/// for that process.
///
/// Mutant: the second unique-id read is not compared with the first (the pid reads as process 100,
/// alive, with parent 7).
#[skuld::test]
fn a_pid_reused_between_the_two_unique_id_reads_is_gone_to_the_process_asked_for() {
    let reused = |kernel: FakeKernel<'static>| {
        kernel
            .on_unique_info(PID, unique(100))
            .on_short_bsd(PID, Ok(short_info(7, libc::SRUN)))
            .on_unique_info(PID, unique(200))
    };
    let kernel = reused(reused(FakeKernel::new()));
    let id = ProcessId::from_parts(PID, 100);
    assert_eq!(id.is_alive_with(&kernel), Liveness::Dead);
    assert_eq!(id.exit_begun_with(&kernel).0, Resolved::Gone);
    assert!(kernel.all_rows_taken());
}

/// A read that asks for no process in particular (the identity and the parent of a pid) answers for
/// the process that holds the pid when the read ends: a holder that changed during the first read is
/// not "no process", the pid still has one. Each change is a new fact, so the read goes on until two
/// unique-id reads agree, and each read made again logs that at `debug`.
///
/// Mutants: a changed holder reads as `Gone` (the first read answers `Gone`, not process 200 or 300); the
/// loop logs nothing.
#[skuld::test]
fn a_read_for_no_process_in_particular_answers_for_the_holder_after_a_reuse() {
    let reused = |kernel: FakeKernel<'static>, from: u64, to: u64| {
        kernel
            .on_unique_info(PID, unique(from))
            .on_short_bsd(PID, Ok(short_info(7, libc::SRUN)))
            .on_unique_info(PID, unique(to))
    };
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let identity = reused(reused(FakeKernel::new(), 100, 200), 200, 300).on_record(PID, 300, short_info(9, libc::SRUN));
    assert_eq!(
        ProcessId::of_with(&identity, PID).0,
        Resolved::Found(ProcessId::from_parts(PID, 300))
    );
    assert!(identity.all_rows_taken());
    let records = crate::log_capture::records_since_on_current_thread(mark, &format!("pid {PID} changed holder"));
    assert!(
        matches!(&records[..], [(log::Level::Debug, _), (log::Level::Debug, _)]),
        "{records:?}"
    );

    let parent = reused(FakeKernel::new(), 100, 200).on_record(PID, 200, short_info(9, libc::SRUN));
    assert_eq!(super::ppid_of(&parent, PID).0, Resolved::Found(9));
    assert!(parent.all_rows_taken());

    let vanished = reused(FakeKernel::new(), 100, 200).on_unique_info(PID, UniqRead::Gone);
    assert_eq!(ProcessId::of_with(&vanished, PID).0, Resolved::Gone);
    assert!(vanished.all_rows_taken());
}

/// A group's member read that names its process ends at the first unique id when that is another's: `Gone`, with
/// nothing else read of the process that holds the pid now.
///
/// Mutant: `group_member` passes `read_identity` no key.
#[skuld::test]
fn a_named_member_whose_pid_another_process_holds_is_gone_at_the_first_unique_id() {
    let kernel = FakeKernel::new().on_unique_info(PID, unique(200));
    let read = super::group_member(&kernel, Candidate::Process(ProcessId::from_parts(PID, 100)), 9);
    assert!(matches!(read, GroupRead::Gone), "got {read:?}");
    assert!(kernel.all_rows_taken());
}

/// The exit read is the flavor-13 record's: not begun while running, begun once `PROC_FLAG_INEXIT`
/// shows or the process is a zombie; `Gone` for another process at the pid; `Unknown` for a refused
/// read, with its errno as the cause.
///
/// Mutants: the zombie state or the flag is not read; another process's record is read as this one's;
/// a refusal is `Gone`, or loses its errno.
#[skuld::test]
fn the_exit_read_is_the_flavor_13_records() {
    let exiting = {
        let mut info = short_info(7, libc::SRUN);
        info.pbsi_flags |= PROC_FLAG_INEXIT;
        info
    };
    let kernel = FakeKernel::new()
        .on_record(PID, 100, short_info(7, libc::SRUN))
        .on_record(PID, 100, exiting)
        .on_record(PID, 100, short_info(7, libc::SZOMB))
        .on_unique_info(PID, unique(200))
        .on_unique_info(PID, UniqRead::Refused(libc::EPERM));
    let id = ProcessId::from_parts(PID, 100);
    assert_eq!(id.exit_begun_with(&kernel).0, Resolved::Found(false), "running");
    assert_eq!(id.exit_begun_with(&kernel).0, Resolved::Found(true), "exiting");
    assert_eq!(id.exit_begun_with(&kernel).0, Resolved::Found(true), "a zombie");
    assert_eq!(id.exit_begun_with(&kernel).0, Resolved::Gone, "another process");
    let (read, cause) = id.exit_begun_with(&kernel);
    assert_eq!(read, Resolved::Unknown);
    let error = cause
        .into_error(&format!("pid {PID}"))
        .expect("the refusal is the cause");
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EPERM), "{error:?}");
    assert!(kernel.all_rows_taken());
}

/// A unique id naming another process, first or second, settles `Gone`: later refusals do not make it `Unknown`.
///
/// Mutants: `exists`, or `ordered_read`, passes `read_identity` no key (the read goes on to the refusal: `Unknown`).
#[skuld::test]
fn a_pid_another_process_holds_is_gone_to_the_id_although_later_reads_are_refused() {
    let then_refused = |kernel: FakeKernel<'static>| {
        kernel
            .on_every_unique_info(PID, || UniqRead::Refused(libc::EPERM))
            .on_every_short_bsd(PID, || Ok(short_info(7, libc::SRUN)))
    };
    let at_the_first = || then_refused(FakeKernel::new().on_unique_info(PID, unique(200)));
    let at_the_second = || {
        then_refused(
            FakeKernel::new()
                .on_unique_info(PID, unique(100))
                .on_unique_info(PID, unique(200)),
        )
    };
    let id = ProcessId::from_parts(PID, 100);
    let rows: [(&str, &dyn Fn() -> FakeKernel<'static>, usize); 2] =
        [("first", &at_the_first, 1), ("second", &at_the_second, 2)];
    for (which, stated, reads) in rows {
        let kernel = stated();
        assert_eq!(id.exists_with(&kernel).0, Existence::Gone, "the {which} unique id");
        assert_eq!(kernel.unique_info_reads(PID), reads, "the {which} unique id");

        let kernel = stated();
        let (read, _) = ProcessId::of_ordered_with(&kernel, PID, None, Some(id.key()), None);
        assert_eq!(read, Resolved::Gone, "the {which} unique id");
        assert_eq!(kernel.unique_info_reads(PID), reads, "the {which} unique id");
    }
}

/// A refused first read says nothing of who holds the pid: `Unknown` to a caller that names the process, with the
/// refusal's errno as the cause.
///
/// Mutant: a refusal given a key is `Gone`, or loses its errno.
#[skuld::test]
fn a_refused_first_read_is_unknown_to_the_id_with_its_errno() {
    let refused = || FakeKernel::new().on_unique_info(PID, UniqRead::Refused(libc::EPERM));
    let errno_of = |cause: crate::identity::UnknownCause| {
        let error = cause.into_error("the process").expect("the refusal is the cause");
        crate::error::first_os_code(&error)
    };
    let id = ProcessId::from_parts(PID, 100);

    let (existence, cause) = id.exists_with(&refused());
    assert_eq!(existence, Existence::Unknown);
    assert_eq!(errno_of(cause), Some(libc::EPERM));

    let (read, cause) = ProcessId::of_ordered_with(&refused(), PID, None, Some(id.key()), None);
    assert_eq!(read, Resolved::Unknown);
    assert_eq!(errno_of(cause), Some(libc::EPERM));
}

/// `created_at` is the start time of the flavor-3 record read between two unique-id reads of the
/// process: `None` when flavor 3 is refused (another user's process) and when the pid changes holder
/// during the read.
///
/// Mutants: the time is made from the key; the refusal or the reuse answers a time.
#[skuld::test]
fn created_at_is_the_flavor_3_start_time_of_the_same_process() {
    let started = {
        // SAFETY: all-zero is a valid `proc_bsdinfo`.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        info.pbi_start_tvsec = 20;
        info.pbi_start_tvusec = 5;
        info
    };
    let kernel = FakeKernel::new()
        .on_unique_info(PID, unique(100))
        .on_bsd_info(PID, Ok(started))
        .on_unique_info(PID, unique(100))
        .on_unique_info(PID, unique(100))
        .on_bsd_info(PID, Err(ReadErr::Refused(libc::EPERM)))
        .on_unique_info(PID, unique(100))
        .on_unique_info(PID, unique(100))
        .on_bsd_info(PID, Ok(started))
        .on_unique_info(PID, unique(200));
    let id = ProcessId::from_parts(PID, 100);
    assert_eq!(
        id.created_at_with(&kernel),
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(20) + Duration::from_micros(5))
    );
    assert_eq!(id.created_at_with(&kernel), None, "another user's process");
    assert_eq!(id.created_at_with(&kernel), None, "the pid changed holder");
    assert!(kernel.all_rows_taken());
}

/// A partial record, of the unique id or of flavor 13, is in the error of the read with its two sizes, and
/// nothing warns of it. An answer that has no place for a cause (`Unknown`) logs it at `debug`, once.
///
/// Mutants: a partial record is an `EIO` without its sizes; the read also warns; the `Unknown` answers log
/// nothing, or log it twice.
#[skuld::test]
fn a_partial_record_is_reported_once_with_its_sizes() {
    const SIZES: &str = "24 of 56 bytes";
    crate::log_capture::install();
    let partial_id = || {
        FakeKernel::new().on_unique_info(
            PID,
            UniqRead::Partial {
                wrote: 24,
                expected: 56,
            },
        )
    };
    let partial_record = || {
        FakeKernel::new()
            .on_unique_info(PID, unique(100))
            .on_short_bsd(
                PID,
                Err(ReadErr::Partial {
                    wrote: 24,
                    expected: 56,
                }),
            )
            .on_unique_info(PID, unique(100))
    };
    let id = ProcessId::from_parts(PID, 100);
    let reports = |mark| crate::log_capture::records_since_on_current_thread(mark, SIZES);
    for stated in [partial_id, partial_record] {
        let mark = crate::log_capture::mark();
        let (read, cause) = id.exit_begun_with(&stated());
        assert_eq!(read, Resolved::Unknown);
        let error = cause
            .into_error("the process")
            .expect("the partial record is the cause");
        assert!(crate::error::said(&error).contains(SIZES), "{error:?}");
        assert_eq!(reports(mark), [], "the error is the one report");

        let mark = crate::log_capture::mark();
        assert_eq!(id.is_alive_with(&stated()), Liveness::Unknown);
        let logged = reports(mark);
        assert!(matches!(logged.as_slice(), [(log::Level::Debug, _)]), "{logged:?}");

        let mark = crate::log_capture::mark();
        assert_eq!(id.exists_with(&stated()).0, Existence::Unknown);
        let logged = reports(mark);
        assert!(matches!(logged.as_slice(), [(log::Level::Debug, _)]), "{logged:?}");
    }
}

/// A flavor-3 read refused for another cause than another user's process (`EPERM`) answers no time,
/// and says so at debug; the `EPERM` is the designed answer and logs nothing.
///
/// Mutant: every refusal is `None` silently (the `EIO` read logs nothing).
#[skuld::test]
fn a_start_time_refused_for_another_cause_is_logged_at_debug() {
    crate::log_capture::install();
    let refused = |errno| {
        FakeKernel::new()
            .on_unique_info(PID, unique(100))
            .on_bsd_info(PID, Err(ReadErr::Refused(errno)))
            .on_unique_info(PID, unique(100))
    };
    let id = ProcessId::from_parts(PID, 100);
    for (errno, logged) in [(libc::EPERM, vec![]), (libc::EIO, vec![log::Level::Debug])] {
        let mark = crate::log_capture::mark();
        assert_eq!(id.created_at_with(&refused(errno)), None, "errno {errno}");
        let levels: Vec<_> = crate::log_capture::records_since_on_current_thread(
            mark,
            &format!("pid {PID}: its start time could not be read"),
        )
        .into_iter()
        .map(|(level, _)| level)
        .collect();
        assert_eq!(levels, logged, "errno {errno}");
    }
}

/// The kernel process's flavor-13 record carries `PROC_FLAG_SYSTEM`, which a process group's member read
/// takes for xnu's `P_SYSTEM`; launchd's and this process's do not.
///
/// Mutant: `PROC_FLAG_SYSTEM` is another bit (pid 0 reads clear, or launchd set).
#[skuld::test]
fn the_kernel_process_alone_is_a_system_process_in_its_flavor_13_record() {
    use crate::identity::{Kernel as _, PROC_FLAG_SYSTEM};
    for (pid, system) in [(0, true), (1, false), (std::process::id(), false)] {
        let info = HostKernel
            .short_bsd(pid)
            .unwrap_or_else(|e| panic!("pid {pid} has a flavor-13 record: {e:?}"));
        assert_eq!(info.pbsi_flags & PROC_FLAG_SYSTEM != 0, system, "pid {pid}");
    }
}

/// A live process that Seatbelt denies this one `proc_pidinfo` of (`EPERM`): the refusal is no answer about
/// it, so it is `Unknown`, never `Gone` or `Dead`.
///
/// Mutant: `UniqRead::Refused` reads as `Gone`.
#[skuld::test]
fn macos_a_live_process_a_sandbox_hides_is_unknown() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(macos_a_live_process_a_sandbox_hides_is_unknown),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let child = crate::test_child::blocker();
    let pid = child.id();
    let id = ProcessId::of(pid).found().expect("the child has an identity");

    crate::test_support::deny_process_info();
    // SAFETY: all-zero is a valid `ProcUniqIdentifierInfo`.
    let mut info: super::ProcUniqIdentifierInfo = unsafe { std::mem::zeroed() };
    // SAFETY: proc_pidinfo writes up to the size given into `info`.
    let wrote = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            super::PROC_PIDUNIQIDENTIFIERINFO,
            1,
            (&raw mut info).cast(),
            size_of::<super::ProcUniqIdentifierInfo>() as libc::c_int,
        )
    };
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert!(
        wrote <= 0 && errno == Some(libc::EPERM),
        "precondition: the sandbox refuses the child's record: {wrote}, errno {errno:?}"
    );

    let read = ProcessId::of(pid);
    assert!(matches!(read, Resolved::Unknown), "got {read:?}");
    assert_eq!(id.exists(), Existence::Unknown);
    assert_eq!(id.is_alive(), Liveness::Unknown);
}

/// The id a child reports is the one `proc_pidinfo` gives for it from outside.
///
/// Mutant: `own_unique_id` reads another flavor or another pid.
#[skuld::test]
fn own_unique_id_is_the_unique_id_of_this_process() {
    use crate::identity::{HostKernel, Kernel as _, UniqRead};
    let own = crate::identity::own_unique_id().expect("own id");
    let UniqRead::Found(by_pid) = HostKernel.unique_info(std::process::id()) else {
        panic!("this process has a unique id")
    };
    assert_eq!(own, by_pid.unique_id);
}
