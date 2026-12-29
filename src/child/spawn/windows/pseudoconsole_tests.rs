//! Children on a real pseudoconsole. The refusals are in `command/flags_tests.rs` and
//! `elevation/windows_tests.rs`, and the stop through the proxy in `child/ctrl_break_proxy_tests.rs`.

use std::io::{Read as _, Write as _};
use std::os::windows::io::AsRawHandle as _;

use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
use windows::Win32::System::Console::{SetConsoleCtrlHandler, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

use crate::child::spawn::spawn_tests::StdSwap;
use crate::stdio::Stdio;
use crate::test_child::pseudoconsole::{mark, start, Pseudoconsole, Questions, Report, CTRL_C};
use crate::test_own_process::{own_process, test_path, Completion};

const ALL_CONSOLES: &str = "console console console";

/// The child reads the line typed into the pseudoconsole, says nothing else, and leaves.
fn assert_reads_what_is_typed(console: &mut Pseudoconsole, child: &crate::Child, mut report: Report) {
    console.type_in("typed\r");
    assert_eq!(report.next(), "read typed");
    assert_eq!(report.release(), "");
    assert!(child.wait().expect("reap").success());
}

/// The child's streams are the pseudoconsole's though this process's stdin and stdout are files, contained or
/// not, and the spawn records that the child is not on this process's console.
///
/// Mutants: `STARTF_USESTDHANDLES` is not set; an inherited stream is this process's; `ConsoleFacts` ignores the
/// setter.
#[skuld::test]
fn the_streams_are_the_pseudoconsoles_when_this_processs_are_redirected() {
    let Some(done) = own_process(
        test_path!(the_streams_are_the_pseudoconsoles_when_this_processs_are_redirected),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut console = Pseudoconsole::open();
    let files = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE].map(|which| (which, tempfile::tempfile().expect("tempfile")));
    let _swaps = files.each_ref().map(|(which, file)| {
        let swap = StdSwap::new(&done, *which);
        swap.set(file.as_raw_handle());
        swap
    });
    for contained in [false, true] {
        let (child, report) = start(&console, &Questions::default(), |cmd| {
            if contained {
                cmd.contain();
            }
        });
        assert_eq!(report.streams, ALL_CONSOLES, "contained: {contained}");
        assert!(
            !crate::StopTarget::from(&child).created_on_our_console(),
            "contained: {contained}"
        );
        console.wait_for_output(&mark(child.pid()));
        assert_reads_what_is_typed(&mut console, &child, report);
    }
}

/// Stops this process from ignoring Ctrl+C, which a child inherits. The setting is process-wide.
fn receive_ctrl_c(_alone: &Completion) {
    // SAFETY: a null routine with `false` only clears this process's "ignore Ctrl+C".
    unsafe { SetConsoleCtrlHandler(None, false) }.expect("clear the Ctrl+C ignore");
}

/// Mutant: `contain()` gives a child on a pseudoconsole the process group it gives any other.
#[skuld::test]
fn a_contained_child_receives_ctrl_c_typed_into_the_pseudoconsole() {
    let Some(done) = own_process(
        test_path!(a_contained_child_receives_ctrl_c_typed_into_the_pseudoconsole),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    receive_ctrl_c(&done);
    let mut console = Pseudoconsole::open();
    let (child, mut report) = start(&console, &Questions::default(), |cmd| _ = cmd.contain());
    assert_eq!(report.streams, ALL_CONSOLES);
    // Before the wait for the event, which never comes to a child that ignores it.
    assert!(!report.ignores_ctrl_c, "the child ignores Ctrl+C");
    console.type_in("\x03");
    assert_eq!(report.next(), CTRL_C);
    assert_reads_what_is_typed(&mut console, &child, report);
}

/// The Ctrl+C is typed before the line, so the console has handled it once the child has read the line.
///
/// Mutant: the setter is ignored on a pseudoconsole.
#[skuld::test]
fn a_child_given_a_process_group_does_not_receive_ctrl_c() {
    let Some(done) = own_process(
        test_path!(a_child_given_a_process_group_does_not_receive_ctrl_c),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    receive_ctrl_c(&done);
    let mut console = Pseudoconsole::open();
    let (child, report) = start(&console, &Questions::default(), |cmd| {
        cmd.contain().new_process_group(true);
    });
    assert_eq!(report.streams, ALL_CONSOLES);
    assert!(report.ignores_ctrl_c, "the child does not ignore Ctrl+C");
    console.type_in("\x03");
    assert_reads_what_is_typed(&mut console, &child, report);
}

/// Mutant: every stream is the pseudoconsole's, whatever the command says.
#[skuld::test]
fn a_piped_stdout_gets_the_output_and_stdin_stays_the_pseudoconsoles() {
    let mut console = Pseudoconsole::open();
    let (mut child, report) = start(&console, &Questions::default(), |cmd| {
        cmd.stdout(Stdio::pipe()).expect("pipe stdout");
    });
    assert_eq!(report.streams, "console other console");
    let mut stdout = child.stdout().expect("the piped stdout");
    assert_reads_what_is_typed(&mut console, &child, report);
    let mut output = String::new();
    stdout.read_to_string(&mut output).expect("read stdout");
    assert!(output.contains(&mark(child.pid())), "{output:?}");
}

/// The child gets descriptor 3 and no inheritable handle that the command did not name.
///
/// Mutant: the pseudoconsole attribute replaces the handle list, so the child inherits the stray handle.
#[skuld::test]
fn descriptor_3_arrives_and_a_handle_the_command_did_not_name_does_not() {
    // Alone: a spawn of another thread could inherit the stray handle.
    let Some(_done) = own_process(
        test_path!(descriptor_3_arrives_and_a_handle_the_command_did_not_name_does_not),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut given = tempfile::NamedTempFile::new().expect("tempfile");
    given.write_all(b"FD3").expect("write");
    let stray = tempfile::Builder::new()
        .prefix("cosca-stray-")
        .tempfile()
        .expect("tempfile");
    // SAFETY: a live handle this test owns.
    unsafe {
        SetHandleInformation(
            HANDLE(stray.as_file().as_raw_handle()),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        )
    }
    .expect("make the stray handle inheritable");

    let mut console = Pseudoconsole::open();
    let questions = Questions {
        read_fd3: true,
        stray: Some(stray.as_file().as_raw_handle()),
    };
    let (child, report) = start(&console, &questions, |cmd| {
        cmd.fd(3, Stdio::from_file(given.reopen().expect("reopen")))
            .expect("descriptor 3");
    });
    assert_eq!(report.streams, ALL_CONSOLES);
    assert_eq!(report.fd3, "FD3");
    assert!(!report.stray.contains("cosca-stray-"), "{}", report.stray);
    assert_reads_what_is_typed(&mut console, &child, report);
}

/// Mutant: the async setter does not pass the pseudoconsole on.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_async_child_is_on_the_pseudoconsole() {
    use crate::test_child::{pseudoconsole::prepare, tokio_command, Console, IDENTITY_READ};

    let mut console = Pseudoconsole::open();
    let mut cmd = tokio_command(Console::Asked);
    let listener = prepare(cmd.as_sync_mut(), &Questions::default());
    // SAFETY: the one spawn is awaited while `console` is open.
    unsafe { cmd.pseudoconsole(console.raw()) };
    let mut child = cmd.spawn().await.expect("spawn on the pseudoconsole");
    let mut report = Report::of(&listener, child.id().expect(IDENTITY_READ));
    assert_eq!(report.streams, ALL_CONSOLES);
    console.wait_for_output(&mark(child.pid()));
    console.type_in("typed\r");
    assert_eq!(report.next(), "read typed");
    assert_eq!(report.release(), "");
    assert!(child.wait().await.expect("reap").success());
}
