//! Asking the installed `pkexec` its version.

use super::super::{detect_with, probe_failed, run_version_probe, version_probe};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{fault, SpawnFailure};
use crate::command::ExecutableSpec;
use crate::elevation::elevation_tests::{facts, forwarding};
use crate::elevation::pkexec::PkexecVersion;
use crate::elevation::plan::launches_pkexec;
use crate::elevation::plan::{FrontState, Os, Transition};
use crate::elevation::{Auth, Backend, Privilege};
use crate::error::{ChildFate, ElevationErrorKind, Error, Failures};
use crate::test_groups::{unprivileged, Group};
use crate::Secret;
use std::path::{Path, PathBuf};

/// An executable-mode `#!/bin/sh` script named `pkexec` holding `body`, in `dir`. Never exec'd
/// itself: a test runs it as `/bin/sh <script>` ([`sh`]), which only reads it. A fork elsewhere in
/// this binary can inherit the writer this creates, and exec'ing the file while that child lives
/// fails with `ETXTBSY`; a rename would keep the same inode, so would not help.
fn script(dir: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("pkexec");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// `/bin/sh <script>`: runs `script` without exec'ing it.
fn sh(script: &Path) -> crate::Command {
    let mut c = crate::test_child::command(crate::test_child::Console::Hidden);
    c.arg("/bin/sh").arg(script);
    c
}

/// A FIFO in `dir`.
fn fifo(dir: &Path) -> PathBuf {
    let path = dir.join("fifo");
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("no NUL");
    // SAFETY: a valid NUL-terminated path; the result is checked.
    assert_eq!(
        unsafe { libc::mkfifo(c.as_ptr(), 0o755) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    path
}

/// The runner clears the probe's environment: `HOME` is set on the probe's own command before
/// the runner sees it, and the script prints a version only with `HOME` gone.
#[skuld::test]
fn the_probe_runs_in_an_empty_environment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pkexec = script(
        dir.path(),
        r#"[ "$*" = --version ] && [ -z "${HOME+set}" ] && echo 'pkexec version 121'"#,
    );
    let mut probe = sh(&pkexec);
    probe.arg("--version").env("HOME", "/cosca-probe-home");
    let got = run_version_probe(probe, &pkexec, SpawnPolicy::SYNC);
    assert!(
        matches!(&got, Ok(PkexecVersion::Parsed { version, release: Some(121) }) if version == "121"),
        "{got:?}"
    );
}

/// The probe execs the pinned file itself, `/proc/self/fd/N`, with `--version`: the file the
/// launch will exec too, whatever the canonical path names by then.
#[skuld::test]
fn the_probe_execs_the_pinned_file_with_dash_dash_version() {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open("/dev/null").expect("open");
    let probe = version_probe(Path::new("/usr/bin/pkexec"), &file);
    assert_eq!(
        probe.get_executable(),
        Some(&ExecutableSpec::Exact(PathBuf::from(format!(
            "/proc/self/fd/{}",
            file.as_raw_fd()
        ))))
    );
    assert_eq!(
        probe.get_arguments(),
        &crate::command::Arguments::Argv(vec!["/usr/bin/pkexec".into(), "--version".into()])
    );
}

/// Only `Backend::Pkexec` with `Auth::Gui`, forwarding no variable, from a caller not already root, on
/// Linux, launches pkexec: every other request is refused by the planner, runs another backend, or
/// runs none.
#[skuld::test]
fn only_a_linux_gui_pkexec_request_from_a_non_root_caller_launches_pkexec() {
    let pkexec_gui = facts(Backend::Pkexec, Auth::Gui);
    assert!(launches_pkexec(Os::Linux, &pkexec_gui, false));
    for backend in [Backend::Auto, Backend::Sudo, Backend::Doas] {
        assert!(
            !launches_pkexec(Os::Linux, &facts(backend, Auth::Gui), false),
            "{backend:?}"
        );
    }
    for auth in [
        Auth::Interactive,
        Auth::NonInteractive,
        Auth::Askpass("/usr/bin/ssh-askpass".into()),
        Auth::Stdin(Secret::new("pw")),
    ] {
        let case = format!("{auth:?}");
        assert!(
            !launches_pkexec(Os::Linux, &facts(Backend::Pkexec, auth), false),
            "{case}"
        );
    }
    assert!(
        !launches_pkexec(Os::Linux, &forwarding(Backend::Pkexec, Auth::Gui), false),
        "forwarding a variable"
    );
    assert!(!launches_pkexec(Os::Linux, &pkexec_gui, true), "already root");
    for os in [Os::MacOs, Os::Unix, Os::Windows] {
        assert!(!launches_pkexec(os, &pkexec_gui, false), "{os:?}");
    }
}

/// The probe's failed exec is the backend's, as the launch's is.
///
/// Mutant: it is its bare `Io`.
#[skuld::test]
fn a_probe_that_cannot_run_says_so() {
    let mut probe = crate::test_child::command(crate::test_child::Console::Hidden);
    probe.arg("/nonexistent/pkexec");
    match run_version_probe(probe, Path::new("/nonexistent/pkexec"), SpawnPolicy::SYNC) {
        Err(Error::Elevation {
            kind: ElevationErrorKind::BackendUnavailable,
            detail,
            source: Some(cause),
        }) => {
            assert!(detail.contains("/nonexistent/pkexec"), "{detail}");
            assert_eq!(crate::error::first_os_code(&cause), Some(libc::ENOENT), "{cause:?}");
        }
        other => panic!("expected BackendUnavailable, got {other:?}"),
    }
}

/// A probe that fails before its exec is its own `Io`, whatever the errno and the state of the file, here a
/// missing one. The step that fails is the child's `chdir`.
///
/// Mutants: a look at the file, or the errno, says whose failure it was; every failure to start is the backend's.
#[skuld::test]
fn a_probe_that_fails_before_its_exec_does_not_blame_the_backend(#[fixture(unprivileged)] _group: &Group) {
    use std::os::unix::fs::PermissionsExt;
    assert!(
        !crate::elevation::is_elevated(),
        "root enters a directory of mode 0: run as an unprivileged user, or set COSCA_TEST_UNPRIVILEGED=0 to opt out"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("pkexec");
    let (closed, plain) = (dir.path().join("closed"), dir.path().join("plain"));
    std::fs::create_dir(&closed).expect("mkdir");
    // Declared after `dir`, so it drops first: the directory can be entered again before it is removed.
    let _restore = crate::test_child::RestoreMode::new(&closed, 0o755);
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    std::fs::write(&plain, "").expect("write a file");
    for (cwd, errno) in [
        (closed, libc::EACCES),
        (dir.path().join("absent"), libc::ENOENT),
        (plain, libc::ENOTDIR),
    ] {
        let mut probe = crate::test_child::command(crate::test_child::Console::Hidden);
        probe.arg(&missing).current_dir(cwd);
        match run_version_probe(probe, &missing, SpawnPolicy::SYNC) {
            Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(errno), "{e:?}"),
            other => panic!("{errno}: expected the chdir's Io, got {other:?}"),
        }
    }
}

/// A probe that could not be spawned keeps its cause's variant: a refused clone is `Unsupported`, as at launch.
///
/// Mutant: every cause becomes an `Io`.
#[skuld::test]
fn a_probe_whose_clone_is_refused_is_unsupported() {
    let refused = SpawnFailure::NotStarted(Error::Unsupported {
        op: "spawn".into(),
        platform: "linux",
        detail: "clone(CLONE_PIDFD) is refused".into(),
        source: None,
    });
    let error = probe_failed(refused, Path::new("/usr/bin/pkexec"));
    assert!(
        matches!(&error, Error::Unsupported { op, .. } if op == "spawn"),
        "{error:?}"
    );
}

/// A probe whose spawn fails after pkexec may have run is that failure's cause: a `MayHaveStarted` would say it
/// of the caller's program, which was never launched.
///
/// Mutant: the spawn's failure is the error as the public spawn gives it.
#[skuld::test]
fn a_probe_that_fails_after_its_start_is_never_may_have_started() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pkexec = script(dir.path(), "echo 'pkexec version 127'");
    fault::set_force_identity_vanished(true);
    let got = run_version_probe(sh(&pkexec), &pkexec, SpawnPolicy::SYNC);
    fault::set_force_identity_vanished(false);
    match got {
        Err(Error::Io(e)) => assert!(e.to_string().contains("reaped by another party"), "{e:?}"),
        other => panic!("expected the bare cause, got {other:?}"),
    }
}

/// What the teardown of a probe says and what failed in it, with no child that comes back, is one warn: the error
/// has no place for it.
///
/// Mutants: a failure, or the detail, is dropped; each is a warn of its own.
#[skuld::test]
fn a_failed_teardown_of_a_probe_whose_child_is_gone_is_one_warn() {
    crate::log_capture::install();
    let failed = |what: &str| std::sync::Arc::new(Error::Io(std::io::Error::other(what.to_owned())));
    let failure = SpawnFailure::started(Error::Io(std::io::Error::other("the cause")), ChildFate::Killed, None)
        .with_detail(Some("a detail".into()))
        .with_cleanup(Some(Failures::new(failed("killing child 4242"), [failed("a look")])));
    let mark = crate::log_capture::mark();
    let error = probe_failed(failure, Path::new("/usr/bin/pkexec"));
    assert_eq!(crate::error::said(&error), crate::error::io_said("the cause"));
    let warns = crate::log_capture::warns_since(mark, "");
    let [warn] = &warns[..] else {
        panic!("one warn: {warns:?}")
    };
    assert!(
        warn.starts_with("teardown after a failed spawn: a detail (")
            && warn.contains("killing child 4242")
            && warn.contains("a look"),
        "{warn}"
    );
}

/// A pkexec that started and ran, but whose wait fails, is the wait's own error: the front is there. With
/// `SIGCHLD` ignored the kernel reaps the child itself and the wait fails with `ECHILD`. The child ends only
/// once the spawn has checked it: it waits for the writer of a FIFO, which that point of the spawn is. (A test
/// is a process of its own under nextest, so the disposition reaches no other.)
///
/// Mutants: a failed wait is the backend's; it is a `MayHaveStarted`.
#[skuld::test]
fn a_probe_whose_wait_fails_after_it_ran_is_the_waits_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let go = fifo(dir.path());
    let pkexec = script(
        dir.path(),
        &format!("read go < '{}'; echo 'pkexec version 127'", go.display()),
    );
    let _release = fault::set_at(fault::SpawnPoint::BeforeAttach, move || {
        std::fs::write(&go, "go\n").expect("release the script");
    });
    // SAFETY: installing the ignore disposition is async-signal-safe and touches no memory; it is
    // restored below.
    let before = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    let got = run_version_probe(sh(&pkexec), &pkexec, SpawnPolicy::SYNC);
    // SAFETY: restores the disposition read above.
    unsafe { libc::signal(libc::SIGCHLD, before) };
    assert!(
        matches!(&got, Err(Error::Io(e)) if e.raw_os_error() == Some(libc::ECHILD)),
        "{got:?}"
    );
}

#[skuld::test]
fn a_probe_that_fails_keeps_its_status_and_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pkexec = script(dir.path(), "echo 'pkexec version 127'; echo 'no agent' >&2; exit 3");
    match run_version_probe(sh(&pkexec), &pkexec, SpawnPolicy::SYNC) {
        Ok(PkexecVersion::Failed { status, stdout, stderr }) => {
            assert!(status.contains('3'), "{status}");
            assert_eq!(stdout, "pkexec version 127\n");
            assert_eq!(stderr, "no agent\n");
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// A PATH dir holding `pkexec` as a symlink to a real script: `(root, PATH dir, canonical file)`.
fn linked_pkexec() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().expect("tempdir");
    let (real_dir, bin) = (root.path().join("real"), root.path().join("bin"));
    for d in [&real_dir, &bin] {
        std::fs::create_dir(d).expect("mkdir");
    }
    let real = std::fs::canonicalize(script(&real_dir, "true")).expect("canonicalize");
    std::os::unix::fs::symlink(&real, bin.join("pkexec")).expect("symlink");
    (root, bin, real)
}

/// `detect` pins the canonical file, not the link.
#[skuld::test]
fn detect_pins_the_canonical_pkexec() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let (_root, bin, real) = linked_pkexec();
    let host = detect_with(
        Some(bin.as_os_str()),
        &crate::lookup::ErrorPolicy::STOP,
        Os::Linux,
        false,
        &facts(Backend::Pkexec, Auth::Gui),
        |p| std::fs::canonicalize(p),
    );
    let FrontState::Found(pkexec) = &host.available.pkexec else {
        panic!("found: {:?}", host.available.pkexec)
    };
    assert_eq!(pkexec.real, real);
    let pin = &pkexec.pin;
    assert!(
        pin.as_raw_fd() >= 3,
        "a pin below 3 would be replaced by the child's stdio"
    );
    let (pinned, file) = (pin.metadata().expect("fstat"), std::fs::metadata(&real).expect("stat"));
    assert_eq!(
        (pinned.dev(), pinned.ino()),
        (file.dev(), file.ino()),
        "the pin is the canonical file"
    );
}

/// A request that does not launch pkexec does not open it, and its pkexec is `Absent`:
/// nothing would read it, so it is not looked for.
#[skuld::test]
fn detect_opens_pkexec_only_for_a_request_that_launches_it() {
    let (_root, bin, _real) = linked_pkexec();
    for (os, request, elevated) in [
        (Os::MacOs, facts(Backend::Pkexec, Auth::Gui), false),
        (Os::Unix, facts(Backend::Pkexec, Auth::Gui), false),
        (Os::Linux, facts(Backend::Pkexec, Auth::Gui), true),
        (Os::Linux, forwarding(Backend::Pkexec, Auth::Gui), false),
        (Os::Linux, facts(Backend::Pkexec, Auth::Interactive), false),
        (Os::Linux, facts(Backend::Sudo, Auth::Gui), false),
        (Os::Linux, facts(Backend::Auto, Auth::Interactive), false),
        (Os::Linux, facts(Backend::Sudo, Auth::NonInteractive), false),
        (Os::Linux, facts(Backend::Doas, Auth::Interactive), false),
    ] {
        let case = format!("{os:?} {request:?} elevated {elevated}");
        let host = detect_with(
            Some(bin.as_os_str()),
            &crate::lookup::ErrorPolicy::STOP,
            os,
            elevated,
            &request,
            |_| panic!("{case}: canonicalised pkexec"),
        );
        assert!(
            matches!(&host.available.pkexec, FrontState::Absent),
            "{case}: {:?}",
            host.available.pkexec
        );
        assert_eq!(host.os, os);
    }
}

/// The error of a front that could not be examined, as the whole chain prints it.
fn unexamined_chain<F: std::fmt::Debug>(state: &FrontState<F>) -> (Option<i32>, String) {
    match state {
        FrontState::Unexamined(error) => (
            crate::error::first_os_code(&**error),
            crate::error::Report(&**error).to_string(),
        ),
        other => panic!("expected Unexamined, got {other:?}"),
    }
}

/// A PATH match whose real file cannot be found is a front that could not be examined: it is
/// not pinned, and the error, with the path, is kept for the planner's refusal.
#[skuld::test]
fn a_pkexec_that_cannot_be_canonicalised_is_unexamined() {
    let (_root, bin, _real) = linked_pkexec();
    let host = detect_with(
        Some(bin.as_os_str()),
        &crate::lookup::ErrorPolicy::STOP,
        Os::Linux,
        false,
        &facts(Backend::Pkexec, Auth::Gui),
        |_| Err(std::io::Error::from_raw_os_error(libc::ELOOP)),
    );
    let (code, chain) = unexamined_chain(&host.available.pkexec);
    assert_eq!(code, Some(libc::ELOOP), "{chain}");
    assert!(chain.contains(&bin.join("pkexec").display().to_string()), "{chain}");
    // The planner reports it as a backend that could not be examined, not as one missing.
    match host.plan(Privilege::Elevated, facts(Backend::Pkexec, Auth::Gui)) {
        Transition::Reject {
            error:
                Error::Elevation {
                    kind: ElevationErrorKind::BackendUnavailable,
                    detail,
                    source: Some(cause),
                },
        } => {
            assert_eq!(crate::error::first_os_code(&*cause), Some(libc::ELOOP));
            assert!(!detail.contains("not on PATH"), "{detail}");
        }
        other => panic!("expected BackendUnavailable caused by ELOOP, got {other:?}"),
    }
}

/// The pin never follows a symlink: a canonical path that is a link by the time it is opened
/// (here, a canonicalize that returns the link itself) is not pinned.
#[skuld::test]
fn a_canonical_path_that_is_a_symlink_is_not_pinned() {
    let (_root, bin, _real) = linked_pkexec();
    let host = detect_with(
        Some(bin.as_os_str()),
        &crate::lookup::ErrorPolicy::STOP,
        Os::Linux,
        false,
        &facts(Backend::Pkexec, Auth::Gui),
        |p| Ok(p.to_path_buf()),
    );
    let (code, chain) = unexamined_chain(&host.available.pkexec);
    assert!(chain.contains(&bin.join("pkexec").display().to_string()), "{chain}");
    // Linux's `O_PATH | O_NOFOLLOW` opens the link itself, which is not a regular file; elsewhere
    // `O_NOFOLLOW` fails the open.
    #[cfg(target_os = "linux")]
    assert!(
        code.is_none() && chain.contains("not a regular file"),
        "{code:?}: {chain}"
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(code, Some(libc::ELOOP), "{chain}");
}

/// A FIFO renamed over the canonical path is neither waited on nor pinned: the open does not block
/// and the file is not regular.
#[skuld::test]
fn a_fifo_at_the_canonical_path_is_not_pinned() {
    let (root, bin, _real) = linked_pkexec();
    let fifo = fifo(root.path());
    let host = detect_with(
        Some(bin.as_os_str()),
        &crate::lookup::ErrorPolicy::STOP,
        Os::Linux,
        false,
        &facts(Backend::Pkexec, Auth::Gui),
        |_| Ok(fifo.clone()),
    );
    let (_, chain) = unexamined_chain(&host.available.pkexec);
    assert!(chain.contains("not a regular file"), "{chain}");
}
