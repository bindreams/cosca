//! The start-up read against real processes, the only check that the private PEB layout holds on the build
//! the tests run on. Each child has written its first line, so its start-up is over; the in-loader states are
//! read in `child::suspended_tests`.

use std::io::Read as _;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::IsProcessInJob;

use super::{read_peb, start_state, Layout, Peb, PebField, StartupRead};
use crate::test_child::ctrl_break::{
    kill_release_reap, spawn_consoleless_root, spawn_member, Handler, FREE_CONSOLE_ENV,
};
use crate::test_child::x86;
#[cfg(target_arch = "aarch64")]
use crate::test_groups::x64_emulation;
use crate::ContainMode;

fn process_of(child: &crate::Child) -> HANDLE {
    HANDLE(child.process_handle())
}

/// A child that has a console of its own (`no_window`) has, after its first line, finished starting with
/// a console handle that is a real one: positive, and not the `4` that is positive and attaches nothing.
///
/// Mutants: the console handle is read from another offset of the block (a pointer, a flag word, not a
/// handle); the bit test is inverted (the finished child reads `Initializing`); `Ldr` is read from another
/// offset (the word is null, so `NotBegun`).
#[skuld::test]
fn a_child_with_a_console_reads_finished_with_a_real_console_handle() {
    let (child, sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| _ = cmd.no_window());

    let state = start_state(process_of(&child)).expect("read a running child");

    assert!(
        matches!(state, StartupRead::Finished { console_handle } if console_handle > 4),
        "finished, with a real console's handle: {state:?}"
    );
    kill_release_reap(&child, sock, false);
}

/// A child that has exited cannot be read, though its handle is held: the read fails, and answers no state.
/// The proxy route reads the child first and looks at it only after a failed read (`stop/proxy.rs`), which
/// rests on this.
///
/// Mutant: a failed read of `Ldr` is taken for a null word (the exited child reads `NotBegun`).
#[skuld::test]
fn a_child_that_has_exited_cannot_be_read() {
    let (child, stdin) = crate::test_child::held_uncontained_blocker(false);
    drop(stdin);
    child.wait().expect("the child ends on the EOF");

    let read = start_state(process_of(&child));

    assert!(read.is_err(), "the read of an exited child answered {read:?}");
}

/// A `DETACHED_PROCESS` child has, after its first line, finished starting with console handle `0`.
///
/// Mutants: the console handle is read from another offset; the parameters pointer is read at another
/// offset of the PEB (the `Ldr` word: a pointer that is not the block, so the handle read is not `0`); the
/// bit test is inverted (the finished child reads `Initializing`).
#[skuld::test]
fn a_detached_child_reads_finished_with_no_console() {
    let (child, sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| _ = cmd.detached());

    let state = start_state(process_of(&child)).expect("read a running child");

    assert_eq!(state, StartupRead::Finished { console_handle: 0 });
    kill_release_reap(&child, sock, false);
}

/// A GUI-subsystem child (the suite's `cosca_testbin_gui`, which opens no window and never attaches to a
/// console) reads, after its handshake, as finished starting with console handle `0`.
///
/// Mutants: the console handle is read from another offset; the bit test is inverted (the finished child
/// reads `Initializing`); `Ldr` is read from another offset (`NotBegun`).
#[skuld::test]
fn a_gui_subsystem_child_reads_finished_with_no_console() {
    let (child, sock) = spawn_consoleless_root();

    let state = start_state(process_of(&child)).expect("read a running child");

    assert_eq!(state, StartupRead::Finished { console_handle: 0 });
    kill_release_reap(&child, sock, false);
}

/// A child that called `FreeConsole` (it reports so on its socket after the call) reads finished with
/// console handle `0`, though it started with a console.
///
/// Mutant: the console handle is read from another offset (not `0`).
#[skuld::test]
fn a_child_that_freed_its_console_reads_finished_with_no_console() {
    let (child, mut sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| {
        cmd.no_window().env(FREE_CONSOLE_ENV, "1");
    });
    let mut freed = [0u8; 1];
    sock.read_exact(&mut freed)
        .expect("the child reports that it freed its console");
    assert_eq!(&freed, b"F");

    let state = start_state(process_of(&child)).expect("read a running child");

    assert_eq!(state, StartupRead::Finished { console_handle: 0 });
    kill_release_reap(&child, sock, false);
}

/// The word read at the listed offset of the PEB is `CrossProcessFlags`: its bit 0, `ProcessInJob`, is set
/// for a child in a Job Object, which a contained child is, and agrees with the OS's own answer.
///
/// Mutant: the flags are read from a neighbouring field (a pointer's half, which is not `1` here).
#[skuld::test]
fn the_cross_process_flags_word_is_the_one_the_listing_places_at_the_offset() {
    let (child, sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| _ = cmd.no_window());
    let process = process_of(&child);
    let mut in_job = windows::core::BOOL(0);
    // SAFETY: the handle is live; `in_job` is the buffer the call writes.
    unsafe { IsProcessInJob(process, None, &mut in_job) }.expect("ask the OS whether the child is in a job");

    let flags = read_peb(process, PebField::CrossProcessFlags).expect("read a running child");

    assert!(in_job.as_bool(), "a contained child is in a Job Object");
    assert_eq!(flags & 1 == 1, in_job.as_bool(), "bit 0 is ProcessInJob: {flags:#x}");
    kill_release_reap(&child, sock, false);
}

/// Which layout `layout_for` gives, over the facts `IsWow64Process2` gives: the build, the host and the child's
/// WOW64 machine.
///
/// Mutants: the host's machine is not compared with the build's (either build); a 32-bit child gets the native
/// layout; a WOW64 child of another machine is let through; a build for neither architecture is let through.
#[skuld::test]
fn only_a_measured_kind_of_child_on_a_measured_host_and_build_has_a_layout() {
    use windows::Win32::System::SystemInformation::{
        IMAGE_FILE_MACHINE_AMD64 as X64, IMAGE_FILE_MACHINE_ARM64 as ARM64, IMAGE_FILE_MACHINE_ARMNT as ARM32,
        IMAGE_FILE_MACHINE_I386 as X86, IMAGE_FILE_MACHINE_UNKNOWN as NONE,
    };

    const X64_ON_ARM64: &str = "the host's native machine (0xaa64) is not this build's (0x8664)";
    const ARM64_ON_X64: &str = "the host's native machine (0x8664) is not this build's (0xaa64)";
    const OTHER_BUILD: &str = "this build of cosca is for neither x64 nor ARM64";
    // (build, host, child's WOW64 machine, its layout or the text the refusal holds)
    let rows: [(_, _, _, Result<Layout, &str>); 11] = [
        (X64, X64, NONE, Ok(Layout::Native)),
        (X64, X64, X86, Ok(Layout::X86)),
        (X64, ARM64, NONE, Err(X64_ON_ARM64)),
        (X64, ARM64, X86, Err(X64_ON_ARM64)),
        (ARM64, ARM64, NONE, Ok(Layout::Native)),
        (ARM64, ARM64, X86, Ok(Layout::X86)),
        (ARM64, ARM64, ARM32, Err("it runs under WOW64 as machine 0x1c4")),
        (ARM64, ARM64, X64, Err("it runs under WOW64 as machine 0x8664")),
        (ARM64, X64, NONE, Err(ARM64_ON_X64)),
        (X86, X86, NONE, Err(OTHER_BUILD)),
        (X86, X64, X86, Err(OTHER_BUILD)),
    ];
    for (build, host, wow64, expected) in rows {
        let got = super::layout_for(build, host, wow64);
        let case = format!("build {:#x}, host {:#x}, wow64 {:#x}", build.0, host.0, wow64.0);
        match (got, expected) {
            (Ok(got), Ok(expected)) => assert_eq!(got, expected, "{case}"),
            (Err(err), Err(text)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{case}: {err}");
                assert!(err.to_string().contains(text), "{case}: {err}");
            }
            (got, expected) => panic!("{case}: got {got:?}, expected {expected:?}"),
        }
    }
}

/// A 32-bit child with a console of its own reads finished, after its first line, with a real console's handle.
///
/// Mutants: the native PEB is read (its console handle is not one: `-1` or `-3`); the parameters pointer is read
/// at the 64-bit offset.
#[skuld::test]
fn a_32_bit_child_with_a_console_reads_finished_with_a_real_console_handle() {
    let (child, stdin) = x86::started(x86::command().no_window());

    let state = start_state(process_of(&child)).expect("read a 32-bit child");

    assert!(
        matches!(state, StartupRead::Finished { console_handle } if console_handle > 4),
        "finished, with a real console's handle: {state:?}"
    );
    x86::end(child, stdin);
}

/// A detached 32-bit child reads finished, after its first line, with console handle `0`.
///
/// Mutants: as for the child with a console.
#[skuld::test]
fn a_detached_32_bit_child_reads_finished_with_no_console() {
    let (child, stdin) = x86::started(x86::command().detached());

    let state = start_state(process_of(&child)).expect("read a 32-bit child");

    assert_eq!(state, StartupRead::Finished { console_handle: 0 });
    x86::end(child, stdin);
}

/// A detached x64 child on an ARM64 host reads finished, once its first line shows its start-up over, with console
/// handle `0`. The other states of such a child are read in `child::suspended_tests`.
///
/// Mutants: as for a native detached child.
#[cfg(target_arch = "aarch64")]
#[skuld::test]
fn a_detached_x64_child_on_arm64_reads_finished_with_no_console(
    #[fixture(x64_emulation)] _group: &crate::test_groups::Group,
) {
    use crate::test_child::held_start;

    let mut child = held_start::command(held_start::x64_image())
        .detached()
        .spawn()
        .expect("spawn the x64 child");
    drop(child.stdin().expect("the child's piped stdin"));
    let mut stdout = child.stdout().expect("the child's piped stdout");
    held_start::await_held(&mut stdout);
    held_start::await_started(stdout);

    let state = start_state(process_of(&child)).expect("read an x64 child");

    assert_eq!(state, StartupRead::Finished { console_handle: 0 });
    child.kill().expect("kill the x64 child");
    child.wait().expect("reap the x64 child");
}

/// The flags and the loader pointer of the 32-bit PEB are where the layout places them: bit 0 of the flags,
/// `ProcessInJob`, is set for a contained child, and the loader data starts with its own size and an
/// `Initialized` of 1 (`PEB_LDR_DATA`: 0x30 bytes in 32 bits).
///
/// Mutants: either is read at its 64-bit offset (the loader pointer's is the process heap's: null and set at the
/// same points, so no read of a state tells them apart).
#[skuld::test]
fn the_32_bit_flags_and_loader_words_are_the_ones_the_layout_places() {
    let (child, stdin) = x86::started(x86::command().no_window());

    let peb = Peb::of(process_of(&child), Layout::X86).expect("the child has a 32-bit PEB");
    let flags = peb.read(PebField::CrossProcessFlags).expect("read a running child");

    let loader = peb.read(PebField::Ldr).expect("read a running child");
    let mut head = [0u8; 5];
    super::read_exact(peb.process, loader, &mut head, "the loader data").expect("read the loader data");

    assert_eq!(flags & 1, 1, "bit 0 is ProcessInJob: {flags:#x}");
    assert_eq!(head, [0x30, 0, 0, 0, 1], "the loader data's Length and Initialized");
    x86::end(child, stdin);
}

/// A 32-bit child that has exited cannot be read, as a native one cannot: the OS gives no 32-bit PEB for it.
///
/// Mutants: a missing 32-bit PEB reads as `NotBegun`; the native PEB is read (its address outlives the child, and
/// the read of its loader pointer is what fails).
#[skuld::test]
fn a_32_bit_child_that_has_exited_cannot_be_read() {
    let (child, stdin) = x86::started(x86::command().no_window());
    drop(stdin);
    child.wait().expect("the child ends on the EOF");

    let err = start_state(process_of(&child)).expect_err("an exited child has no start-up state");

    assert_eq!(err.to_string(), "the process has no PEB");
}

/// A native child's handle without `PROCESS_VM_READ` is the error, naming the failed read: the first read of the
/// child's memory is refused with access denied.
///
/// Mutant: a refused read reads as `NotBegun`.
#[skuld::test]
fn a_handle_that_cannot_read_the_childs_memory_is_an_error_naming_the_failed_read() {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let (child, sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| _ = cmd.no_window());
    // SAFETY: a plain open by pid of a child this test holds, closed below.
    let limited = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, child.pid()) }
        .expect("open the child without the right to read its memory");
    let err = start_state(limited).expect_err("the memory of the child is not readable through this handle");
    // SAFETY: the handle was opened above and is used no more.
    unsafe { CloseHandle(limited) }.expect("close the handle");

    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(
        err.to_string().contains("ReadProcessMemory(the PEB's loader pointer)"),
        "{err}"
    );
    kill_release_reap(&child, sock, false);
}

/// The word read at the listed offset of the PEB as `ProcessParameters` points at the parameters block: the
/// block's `Length` field (the second `ULONG`) is at least the size the `windows` crate gives the struct.
///
/// Mutant: the pointer is read from a neighbouring field (the loader data's pointer: its second `ULONG` is
/// `1`).
#[skuld::test]
fn the_parameters_word_is_the_one_the_listing_places_at_the_offset() {
    let (child, sock, _) = spawn_member(Handler::Ignore, None, ContainMode::Strongest, |cmd| _ = cmd.no_window());
    let process = process_of(&child);

    let block = read_peb(process, PebField::ProcessParameters).expect("read a running child");

    let mut head = [0u8; 8];
    super::read_exact(process, block, &mut head, "the block's lengths").expect("read the block");
    let length = u32::from_ne_bytes(head[4..].try_into().unwrap()) as usize;
    assert!(
        length >= std::mem::size_of::<windows::Win32::System::Threading::RTL_USER_PROCESS_PARAMETERS>(),
        "the block's Length: {length:#x}"
    );
    kill_release_reap(&child, sock, false);
}
