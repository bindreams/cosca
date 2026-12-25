//! The teardown of the `pkexec --version` child an elevated spawn makes follows that spawn's own policy. Each test
//! runs the whole elevated spawn over a `PATH` that holds only a fake pkexec, which never ends by itself.

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::rc::Rc;

use crate::child::owned::teardown::LEFT;
use crate::child::spawn::failure::seams;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{fault, spawn_uncommitted};
use crate::elevation::{Auth, Backend};
use crate::error::Error;
use crate::identity::HostKernel;
use crate::log_capture::warns_since;
use crate::test_child::Console;
use crate::test_groups::{unprivileged, Group};
use crate::test_own_process::{own_process, test_path};
use crate::wait::block_probe;

/// The machine and the code of [`never_ends`]: a `pause` (`ppoll` on aarch64, which has no `pause`) in a loop.
#[cfg(target_arch = "x86_64")]
const ENDLESS: (u16, &[u8]) = (libc::EM_X86_64, b"\xb8\x22\x00\x00\x00\x0f\x05\xeb\xf7");
#[cfg(target_arch = "aarch64")]
const ENDLESS: (u16, &[u8]) = (
    libc::EM_AARCH64,
    b"\x00\x00\x80\xd2\x01\x00\x80\xd2\x02\x00\x80\xd2\x03\x00\x80\xd2\x28\x09\x80\xd2\x01\x00\x00\xd4\xfa\xff\xff\x17",
);

/// A static ELF that runs until a signal ends it, whatever its arguments. An ELF, because the probe runs the file
/// through a descriptor that is closed at the exec, where a script's interpreter would not find it.
fn never_ends() -> Vec<u8> {
    const BASE: u64 = 0x40_0000;
    const HEADERS: u16 = 64 + 56;
    let (machine, code) = ENDLESS;
    let size = u64::from(HEADERS) + code.len() as u64;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    // The file header: an executable for `machine`, whose code follows the one program header.
    elf.extend([libc::ET_EXEC, machine].map(u16::to_le_bytes).concat());
    elf.extend(1u32.to_le_bytes());
    elf.extend([BASE + u64::from(HEADERS), 64, 0].map(u64::to_le_bytes).concat());
    elf.extend(0u32.to_le_bytes());
    elf.extend([64u16, 56, 1, 0, 0, 0].map(u16::to_le_bytes).concat());
    // The program header: the whole file, readable and executable, at `BASE`.
    elf.extend([libc::PT_LOAD, libc::PF_R | libc::PF_X].map(u32::to_le_bytes).concat());
    elf.extend([0, BASE, BASE, size, size, 0x1_0000].map(u64::to_le_bytes).concat());
    assert_eq!(elf.len(), usize::from(HEADERS));
    elf.extend(code);
    elf
}

/// What a spawn whose version probe failed did with the probe's child.
struct Probed {
    error: Error,
    pid: u32,
    /// The warns that were out when the thread first waited without a deadline; `None`: it never did.
    warns_at_wait: Option<Vec<String>>,
    /// Every warn of the spawn.
    warns: Vec<String>,
}

/// Runs an elevated spawn under `policy`, whose version probe the caller makes fail, over a fake pkexec in `dir`.
/// Only this function's own kill ends the probe's child: when the spawn waits for it, or else after the spawn.
fn failed_probe(dir: &Path, policy: SpawnPolicy) -> Probed {
    assert!(
        !crate::elevation::is_elevated(),
        "an elevated caller runs the program as is, with no pkexec: run as an unprivileged user, or set \
         COSCA_TEST_UNPRIVILEGED=0 to opt out"
    );
    crate::log_capture::install();
    let pkexec = dir.join("pkexec");
    if !pkexec.exists() {
        std::fs::write(&pkexec, never_ends()).expect("write the fake pkexec");
        std::fs::set_permissions(&pkexec, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    // The caller is a process of its own.
    std::env::set_var("PATH", dir);
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.arg("/bin/true")
        .elevation_backend(Backend::Pkexec)
        .elevation_auth(Auth::Gui);

    let mark = crate::log_capture::mark();
    let pid = Rc::new(Cell::new(None));
    let warns_at_wait = Rc::new(Cell::new(None));
    let _started = fault::set_at(fault::SpawnPoint::BeforeAttach, {
        let pid = Rc::clone(&pid);
        move || pid.set(Some(fault::spawn_pid()))
    });
    let _waits = block_probe::on_each_block({
        let (pid, warns_at_wait) = (Rc::clone(&pid), Rc::clone(&warns_at_wait));
        let mut waited = false;
        move |block| {
            if block.is_round() && block.armed.is_none() && !std::mem::replace(&mut waited, true) {
                warns_at_wait.set(Some(warns_since(mark, "")));
                kill(pid.get().expect("the probe is the one child waited for"));
            }
        }
    });
    let error = match spawn_uncommitted(&mut cmd, policy, HostKernel) {
        Err(failure) => failure.expect_not_started(),
        Ok(child) => panic!("the elevated spawn succeeded (child {:?})", child.pid()),
    };
    let warns = warns_since(mark, "");
    let pid = pid.get().expect("the probe started");
    let warns_at_wait = warns_at_wait.take();
    if warns_at_wait.is_none() {
        kill(pid);
        assert!(
            crate::child::front_kill_tests::reap(pid).is_some(),
            "the child given up is left for this process to reap"
        );
    }
    Probed {
        error,
        pid,
        warns_at_wait,
        warns,
    }
}

/// Kills the probe's child by its pid, which neither the refused nor the swallowed sends of cosca reach.
fn kill(pid: u32) {
    // SAFETY: `pid` is this process's own child, which nothing has reaped yet.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
}

/// [`failed_probe`] whose probe fails after its exec, with the kill of its child refused, as that of a setuid pkexec
/// is.
fn unkillable_probe(policy: SpawnPolicy) -> Probed {
    let dir = tempfile::tempdir().expect("tempdir");
    let refused = crate::signal::seams::refuse_kills();
    fault::set_force_attach_failure(true);
    let probed = failed_probe(dir.path(), policy);
    fault::set_force_attach_failure(false);
    drop(refused);
    assert!(
        matches!(&probed.error, Error::Containment { .. }),
        "the attach's error: {:?}",
        probed.error
    );
    probed
}

/// The one warn of an [`unkillable_probe`]: the drop of its child, which ended as `ended`, with the kill that was
/// refused.
fn unkillable_warn(pid: u32, ended: &str) -> String {
    let refused = std::io::Error::from_raw_os_error(libc::EPERM);
    let failed = crate::error::io_said(format!("killing child {pid}: {refused}"));
    format!(
        "child {pid} was dropped without wait or leak; {ended}; its teardown failed: child {pid} could not be \
         terminated ({failed})"
    )
}

/// Under an async spawn's policy, a version probe that fails after its exec and cannot be killed is given up: the
/// spawn does not wait for it, and its one warn names the pid, that the child was given up and the refused kill.
///
/// Mutants: the probe is spawned under the sync policy, whatever the spawn's; the refused kill is not said, or is
/// a warn of its own.
#[skuld::test]
fn an_async_spawn_does_not_wait_for_a_version_probe_it_cannot_kill(#[fixture(unprivileged)] _group: &Group) {
    let Some(_done) = own_process(
        test_path!(an_async_spawn_does_not_wait_for_a_version_probe_it_cannot_kill),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let probed = unkillable_probe(SpawnPolicy::LET_GO);
    assert_eq!(probed.warns_at_wait, None, "the spawn waited for the probe");
    let ended = format!("it had not exited yet{LEFT}");
    assert_eq!(probed.warns, [unkillable_warn(probed.pid, &ended)]);
}

/// Under the sync policy the same probe is waited for, and reaped, and its one warn says that and the refused kill.
///
/// Mutants: every probe's child is let go; the refused kill is not said, or is a warn of its own.
#[skuld::test]
fn a_sync_spawn_waits_for_a_version_probe_it_cannot_kill(#[fixture(unprivileged)] _group: &Group) {
    let Some(_done) = own_process(
        test_path!(a_sync_spawn_waits_for_a_version_probe_it_cannot_kill),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let probed = unkillable_probe(SpawnPolicy::SYNC);
    assert!(
        probed.warns_at_wait.is_some(),
        "the spawn did not wait for the probe: {:?}",
        probed.warns
    );
    let status = std::process::ExitStatus::from_raw(libc::SIGKILL);
    let ended = format!("waited for it and reaped it ({status})");
    assert_eq!(probed.warns, [unkillable_warn(probed.pid, &ended)]);
}

/// A version probe whose output cannot be read is killed and waited for. The wait warns past the threshold of the
/// spawn's policy, once and before it blocks, and not at all under a policy with none. The kill is answered as
/// delivered and is not, so the child is still there when the wait starts.
///
/// Mutant: the probe is spawned under the sync policy, whatever the spawn's.
#[skuld::test]
fn a_version_probe_that_cannot_be_read_is_waited_for_as_its_spawns_policy_says(
    #[fixture(unprivileged)] _group: &Group,
) {
    let Some(_done) = own_process(
        test_path!(a_version_probe_that_cannot_be_read_is_waited_for_as_its_spawns_policy_says),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    crate::test_seccomp::swallow_pidfd_signals_on_this_thread();
    for (policy, warned) in [(SpawnPolicy::WARNS_AT_ONCE, 1), (SpawnPolicy::SYNC, 0)] {
        let pump = seams::fail_the_next_pump();
        let probed = failed_probe(dir.path(), policy);
        drop(pump);
        assert!(
            matches!(&probed.error, Error::Io(e) if e.to_string() == seams::FAILURE),
            "{policy:?}: the read's error: {:?}",
            probed.error
        );
        let at_wait = probed.warns_at_wait.expect("the spawn waits for the child it killed");
        assert_eq!(at_wait, probed.warns, "{policy:?}: a warn came after the wait began");
        let who = format!("child {} ", probed.pid);
        assert!(
            at_wait.len() == warned
                && at_wait
                    .iter()
                    .all(|warn| warn.starts_with(&who) && warn.contains("still waiting for it to exit")),
            "{policy:?}: {at_wait:?}"
        );
    }
}
