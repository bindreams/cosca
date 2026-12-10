//! `stop::send_wm_close` against real windows: the lib's test binary re-run as a GUI process
//! ([`crate::test_child::wm_close_gui`]), which creates its windows off screen and prints what each receives.
//! The send posts `WM_CLOSE` to top-level windows of the desktop, and the tests open windows and a console,
//! create desktops and a window station, and start a process on one of them, so these tests are the
//! `WM_CLOSE` group: they run on CI, and a host runs them only after consenting
//! (`COSCA_TEST_WM_CLOSE_CONSENT=1`) or turns them off (`COSCA_TEST_WM_CLOSE=0`).
//!
//! The tests wait on nothing but the process's own message queue: every `PostMessageW` of the send has
//! returned before a test writes `flush`, the process takes its messages in the order they were posted, and it
//! prints `flushed` last (see the module doc of the GUI process). Each test fails its mutant by an assertion on
//! the lines it read.
//!
//! The refusal of a window of higher integrity has no real test here: the fold's table covers it.
//!
//! One row also runs on a window station that is not interactive, as a service's is, from a host process
//! ([`crate::test_child::wm_close_station`]). It needs an elevated Administrator.

use std::ffi::{c_void, OsStr};
use std::io::{BufRead as _, BufReader};
use std::os::windows::io::AsHandle as _;
use std::time::Duration;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{SetLastError, ERROR_ALREADY_EXISTS, GENERIC_ALL, HWND};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, GetProcessWindowStation,
    SetProcessWindowStation, SetThreadDesktop, DESKTOP_CONTROL_FLAGS, HDESK, HWINSTA,
};
use windows::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, WINSTA_ALL_ACCESS};

use super::wm_close_tests::{detail_of, fake_tree, sent_over, wm_close_call};
use super::{asked, list_windows, Class};
use crate::containment::{SendAnswer, UnsentKind};
use crate::error::Error;
use crate::identity::{spawn_kernel, FakeKernel};
use crate::os_process::fake::{Answer, FakeProcess};
use crate::stop;
use crate::test_child::over_fake::child_with;
use crate::test_child::wm_close_gui::{Gui, Mode, Plan};
use crate::test_child::wm_close_station::{asked_lines, on_an_interactive_station, ROLE as HOST};
use crate::test_groups::{wm_close, Group};
use crate::test_reexec::SCRUBBED_ENV;
use crate::test_spawn::console_flags::Console;
use crate::test_spawn::raw_spawn::{spawn_locked_raw_with, RawOptions, RawStdio};
use crate::{ContainMode, StopTarget};

/// The lines, sorted: the order in which the posts were taken is not the test's to rely on.
fn sorted(mut lines: Vec<String>) -> Vec<String> {
    lines.sort();
    lines
}

/// The visible unowned windows are asked, tool window included, and no other: a hidden window, an owned popup
/// and the input-method helper windows that every GUI thread has are not. The same two receipts come on the
/// runner's interactive desktop and on a window station that is not interactive, where a window the program
/// has shown is visible by its own style while `IsWindowVisible` says it is not.
///
/// Mutants: a hidden or an owned window is asked (an extra receipt); the tool window is skipped (a receipt is
/// missing); nothing is posted (both are missing); `IsWindowVisible` is the test of visibility (the
/// non-interactive station answers `Unsupported`, and its line is an `error`); visibility is not tested (the
/// hidden window is asked on both stations).
///
/// Runs in its own process: [`Station::desktop`] moves the whole process to the new station while it makes the
/// desktop.
///
/// Its first half asserts that the process is on an interactive station before it asks. Mutant (CI only): that
/// assert is removed or inverted, so a runner whose station is not interactive passes under the label "the
/// interactive desktop".
#[skuld::test]
fn the_visible_unowned_windows_are_asked_and_no_other(#[fixture(wm_close)] _group: &Group) {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(the_visible_unowned_windows_are_asked_and_no_other),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert!(
        on_an_interactive_station(),
        "the runner's station is not interactive, so its lines would not be the interactive desktop's"
    );
    let on_the_interactive_desktop = asked_lines();
    let on_a_station_that_is_not_interactive = lines_from_the_host_on_a_private_station();
    for (station, lines) in [
        ("the interactive desktop", on_the_interactive_desktop),
        (
            "a station that is not interactive",
            on_a_station_that_is_not_interactive,
        ),
    ] {
        assert_eq!(sorted(lines), ["root close main", "root close tool"], "{station}");
    }
}

/// A program that handles `WM_CLOSE` by default closes its main window and exits. Mutant: the main window is
/// not asked, so the process flushes instead of ending ([`Gui::lines_until_gone`] fails at its `flushed`).
#[skuld::test]
fn a_program_that_handles_the_close_by_default_exits(#[fixture(wm_close)] _group: &Group) {
    let mut gui = Gui::start(&Plan::new(Mode::Closing), |_| {});
    stop::send_wm_close(&StopTarget::from(&gui.child)).expect("send WM_CLOSE");
    gui.flush();
    assert_eq!(gui.lines_until_gone(), Vec::<String>::new());
    assert_eq!(gui.child.wait().expect("reap the process").code(), Some(0));
}

/// A process whose only window is hidden is asked nothing, and the answer says why. Mutant: a hidden window is
/// asked (a receipt, and no `Unsupported`).
#[skuld::test]
fn a_process_with_only_a_hidden_window_is_refused_and_asked_nothing(#[fixture(wm_close)] _group: &Group) {
    let plan = Plan {
        hide_main: true,
        ..Plan::new(Mode::Reporting)
    };
    let mut gui = Gui::start(&plan, |_| {});
    let error = stop::send_wm_close(&StopTarget::from(&gui.child)).expect_err("no window is visible");
    let Error::Unsupported { detail, .. } = &error else {
        panic!("{error:?}")
    };
    assert!(
        detail.contains("has no unowned top-level window with the `WS_VISIBLE` style"),
        "{detail}"
    );
    gui.flush();
    assert_eq!(gui.lines_until_flushed(), Vec::<String>::new());
}

/// A console program with a console of its own: its console window is in the real listing under the console
/// class, the rule selects it under whichever pid it is listed (the child's, its parent's or `OpenConsole.exe`'s)
/// and selects no window for the child, and the send is refused. A
/// post to a console window would be `CTRL_CLOSE_EVENT` for every process on the console. Mutant: the class is
/// not read (the listing holds the console window as an ordinary one).
#[skuld::test]
fn a_consoles_window_is_in_the_listing_as_one_and_is_never_asked(#[fixture(wm_close)] _group: &Group) {
    let gui = Gui::start(&Plan::new(Mode::Console), |_| {});
    let handle: isize = gui
        .startup
        .iter()
        .find_map(|line| line.strip_prefix("root console "))
        .expect("the process printed its console window")
        .parse()
        .expect("a handle");
    assert_ne!(
        handle, 0,
        "this test needs a host whose AllocConsole gives the process a console window"
    );

    // The console window's owner is the child, its parent or `OpenConsole.exe`, depending on the console,
    // and a host process may own windows of its own.
    let mut owner = 0u32;
    // SAFETY: `owner` is a live out-parameter.
    unsafe { GetWindowThreadProcessId(HWND(handle as *mut c_void), Some(&mut owner)) };
    assert_ne!(owner, 0, "the console window the process printed is gone");

    let listing = list_windows(&[owner, gui.child.pid()]).expect("list the windows of the console's owner");
    let console = listing
        .iter()
        .find(|window| window.hwnd == handle)
        .expect("the listing holds the console window the process printed");
    assert_eq!(console.class, Class::Console, "{console:?}");
    assert!(
        asked(&listing, console.pid)
            .iter()
            .all(|asked| asked.window.hwnd != handle),
        "the rule selects the console window under the pid it is listed under: {:?}",
        asked(&listing, console.pid)
    );
    assert!(
        asked(&listing, gui.child.pid()).is_empty(),
        "the rule selects a window of the console program: {:?}",
        asked(&listing, gui.child.pid())
    );

    let error = stop::send_wm_close(&StopTarget::from(&gui.child)).expect_err("the process has no window to ask");
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
}

/// Every member of the contained tree is asked, over each way a tree is contained: a parent and the copy it
/// started both take a close, and each reports its main window. Mutant: only the root is asked (the copy's
/// receipt is missing).
#[skuld::test]
fn a_tree_target_asks_every_member(#[fixture(wm_close)] _group: &Group) {
    for mode in [ContainMode::Strongest, ContainMode::TreeWalk] {
        let plan = Plan {
            with_child: true,
            ..Plan::new(Mode::Reporting)
        };
        let mut gui = Gui::start(&plan, |cmd| {
            cmd.contain_with(mode);
            cmd.graceful_stop(stop::send_wm_close);
        });
        gui.child.terminate_tree().expect("terminate_tree through WM_CLOSE");
        gui.flush();
        assert_eq!(
            sorted(gui.lines_until_flushed()),
            ["child close main", "root close main"],
            "{mode:?}"
        );
    }
}

/// `graceful_shutdown_tree`, end to end: the parent and its copy are closed, and the call returns the parent's
/// exit, which a close made and a kill would not (the exit code is 0). The 30 s grace is a failure bound, not
/// the condition under test. Mutant: nothing is posted, so the sweep ends the tree and the status is a kill's.
#[skuld::test]
fn graceful_shutdown_tree_closes_the_parent_and_its_copy(#[fixture(wm_close)] _group: &Group) {
    let plan = Plan {
        with_child: true,
        ..Plan::new(Mode::Closing)
    };
    let mut gui = Gui::start(&plan, |cmd| {
        cmd.contain();
        cmd.graceful_stop(stop::send_wm_close);
    });
    let status = gui
        .child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("graceful_shutdown_tree through WM_CLOSE");
    assert_eq!(status.code(), Some(0), "{status:?}");
    // Every process of the tree is gone when the stdout they share ends.
    assert_eq!(gui.lines_until_gone(), Vec::<String>::new());
}

/// The handle is held as a number, so the guard can be shared with the thread that is assigned the desktop.
struct Desktop(isize);

impl Desktop {
    /// A fresh, empty desktop named `name` on this process's window station.
    fn create(name: &str) -> Desktop {
        let name = HSTRING::from(name);
        // SAFETY: a NUL-terminated name; no device, mode or security attributes. The handle is closed by `drop`.
        let desktop = unsafe {
            CreateDesktopW(
                &name,
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                GENERIC_ALL.0,
                None,
            )
        }
        .expect("create a desktop");
        Desktop(desktop.0 as isize)
    }

    fn handle(&self) -> HDESK {
        HDESK(self.0 as *mut c_void)
    }

    /// Makes the calling thread, which must own no window, run on this desktop.
    fn assign_to_this_thread(&self) {
        // SAFETY: the handle is live; the calling thread owns no window or hook.
        unsafe { SetThreadDesktop(self.handle()) }.expect("assign the desktop to a thread that owns no window");
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: the handle `create` made, closed once.
        let closed = unsafe { CloseDesktop(self.handle()) };
        if !std::thread::panicking() {
            closed.expect("close the desktop");
        }
    }
}

/// A window station made for a test, named for this process and closed on every way out of the test, after the
/// desktops made on it. Any station other than `WinSta0` is not interactive, whoever makes it, so none of its
/// desktops is visible. Naming a station needs a member of Administrators (Microsoft's reference for
/// `CreateWindowStationW`, `lpwinsta`: "Only members of the Administrators group are allowed to specify a
/// name").
struct Station(isize);

impl Station {
    fn create() -> Station {
        let name = HSTRING::from(Self::name());
        // SAFETY: a NUL-terminated name; no security attributes. The handle is closed by `drop`.
        let station = unsafe { CreateWindowStationW(&name, 0, WINSTA_ALL_ACCESS as u32, None) }.expect(
            "create a window station: a named one needs a member of Administrators, so this test needs an \
             elevated Administrator (COSCA_TEST_WM_CLOSE=0 turns the group off)",
        );
        Station(station.0 as isize)
    }

    fn name() -> String {
        format!("cosca-test-{}", std::process::id())
    }

    fn handle(&self) -> HWINSTA {
        HWINSTA(self.0 as *mut c_void)
    }

    /// A fresh desktop named `name` on this station. The process is moved to the station while it is made, and
    /// back before this returns.
    fn desktop(&self, name: &str) -> Desktop {
        // SAFETY: a call with no arguments; the handle it returns is the process's own, which is not closed.
        let home = unsafe { GetProcessWindowStation() }.expect("this process's window station");
        // SAFETY: the handle is live.
        unsafe { SetProcessWindowStation(self.handle()) }.expect("move this process to the station");
        let desktop = std::panic::catch_unwind(|| Desktop::create(name));
        // SAFETY: the process's own station, put back.
        unsafe { SetProcessWindowStation(home) }.expect("move this process back to its station");
        desktop.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: the handle `create` made, closed once.
        let closed = unsafe { CloseWindowStation(self.handle()) };
        if !std::thread::panicking() {
            closed.expect("close the window station");
        }
    }
}

/// The lines [`HOST`] prints when it runs on a desktop of a window station of its own, which is not
/// interactive. The host has exited when this returns, and a host that failed is a panic that shows what it
/// printed.
fn lines_from_the_host_on_a_private_station() -> Vec<String> {
    let station = Station::create();
    let desktop_name = "Default";
    let _desktop = station.desktop(desktop_name);

    let desktop_path = format!("{}\\{desktop_name}", Station::name());
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    let options = RawOptions {
        stdio: RawStdio::Given {
            stdin: None,
            output: writer.as_handle(),
        },
        desktop: Some(OsStr::new(&desktop_path)),
        env_remove: &SCRUBBED_ENV,
        ..Default::default()
    };
    let host = spawn_locked_raw_with(
        std::env::current_exe().expect("current_exe"),
        &HOST.argv(&[]),
        &[],
        0,
        Console::Hidden,
        options,
    )
    .expect("start the host on the station's desktop");
    // The host holds the only write end that is left, so the read ends when it and what it started are gone.
    drop(writer);
    let lines: Vec<String> = BufReader::new(reader)
        .lines()
        .collect::<Result<_, _>>()
        .expect("read what the host printed");

    let code = host.wait().expect("wait for the host to exit");
    assert_eq!(code, 0, "the host failed; it printed {lines:?}");
    lines
}

/// A desktop with no top-level window is a send that found no window, which is `Unsupported` with nothing
/// sent. `EnumWindows` answers FALSE with last error 0 there, which is no failure. The child is a console
/// program on another desktop; the thread that sends has made no window, so it can be assigned the desktop.
/// The thread carries a stale last error (`ERROR_ALREADY_EXISTS`) before each call, as a service's does.
///
/// Mutants: the clear of the last error removed (the direct listing answers an error, and so does the send);
/// the listing's FALSE read as a failure (`Io`, from the listing and from the send).
#[skuld::test]
fn a_desktop_with_no_window_is_answered_as_no_window_asked(#[fixture(wm_close)] _group: &Group) {
    let (child, stdin) = crate::test_child::held_contained_blocker(crate::Stdio::null());
    let desktop = Desktop::create(&format!("cosca-wm-close-{}", std::process::id()));
    let (listing, answer) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                desktop.assign_to_this_thread();
                // SAFETY: sets this thread's last error.
                unsafe { SetLastError(ERROR_ALREADY_EXISTS) };
                let listing = list_windows(&[child.pid()]);
                // SAFETY: as above.
                unsafe { SetLastError(ERROR_ALREADY_EXISTS) };
                (listing, sent_over(&child, false, list_windows))
            })
            .join()
            .expect("the sending thread")
    });
    let listing = listing.expect("an empty desktop lists as no window");
    assert!(listing.is_empty(), "{listing:?}");
    let SendAnswer::NotSent(error, kind) = answer else {
        panic!("{answer:?}")
    };
    assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    assert!(
        detail_of(&error).contains("has no unowned top-level window"),
        "{error:?}"
    );
    assert_eq!(kind, UnsentKind::NotSent);
    drop(stdin);
    child.wait().expect("reap the child");
}

// The one look at the root, over a fake root -----
//
// The root is a fake whose pid no process has, so no window is asked or posted to, but a root target lists this
// desktop's windows: these rows are in the group.

/// A root target whose root asked no window is answered by the one look at the root, made after the listing:
/// `RootExited` for a root that had exited (the call is `Ok`), whether or not the child has an identity, and
/// the refusal for a running one that shows no window. The fake root states one look, and a second fails the
/// call as asked past the stated facts.
///
/// Mutants: the look is dropped (the exited root is the no-window refusal); the exited root is answered as the
/// running one, or the running one as exited; a child with no identity is refused; a look is made before the
/// listing too (past the stated look).
#[skuld::test]
fn a_root_target_is_answered_by_the_one_look_after_the_listing(#[fixture(wm_close)] _group: &Group) {
    for (look, identity) in [(Answer::Exited, true), (Answer::Exited, false), (Answer::Running, true)] {
        let root = FakeProcess::new([look]).with_kernel(spawn_kernel(FakeKernel::new()));
        let mut child = child_with(&root, fake_tree());
        if !identity {
            child.id = None;
        }
        let row = format!("look: {look:?}, identity: {identity}");
        match (look, sent_over(&child, false, list_windows)) {
            (Answer::Exited, SendAnswer::RootExited(error)) => {
                assert!(
                    detail_of(&error).contains("had exited when cosca looked"),
                    "{row}: {error:?}"
                );
            }
            (Answer::Running, SendAnswer::NotSent(error, _)) => {
                assert!(
                    detail_of(&error).contains("has no unowned top-level window"),
                    "{row}: {error:?}"
                );
            }
            (_, other) => panic!("{row}: {other:?}"),
        }
        assert_eq!(root.looks(), 1, "{row}: one look");
    }
    let exited = FakeProcess::new([Answer::Exited]).with_kernel(spawn_kernel(FakeKernel::new()));
    wm_close_call(&child_with(&exited, fake_tree()), false, list_windows)
        .expect("a root that had exited is answered Ok");
}

/// A look at the root that fails is the answer, with nothing sent: no other look stands in for it.
///
/// Mutants: the failure is answered as an exit, or as the refusal for a process with no window.
#[skuld::test]
fn a_look_that_fails_is_the_answer(#[fixture(wm_close)] _group: &Group) {
    let root = FakeProcess::new([Answer::Err(std::io::ErrorKind::Other)]).with_kernel(spawn_kernel(FakeKernel::new()));
    let child = child_with(&root, fake_tree());
    let answer = sent_over(&child, false, list_windows);
    let SendAnswer::NotSent(error, UnsentKind::NotSent) = &answer else {
        panic!("{answer:?}")
    };
    assert!(
        !matches!(error, Error::Unsupported { .. }),
        "the look's own error, not the no-window refusal: {error:?}"
    );
}

/// A real child that has exited is answered `Ok`, with nothing asked: its desktop listing names no window of
/// it, and the look at the root after the listing finds it exited.
///
/// Mutant: the look at the root is dropped, so the answer is the refusal for a process with no window.
#[skuld::test]
fn an_exited_child_is_answered_ok(#[fixture(wm_close)] _group: &Group) {
    let (child, stdin) = crate::test_child::held_uncontained_blocker(false);
    drop(stdin);
    child.wait().expect("the child ends on the EOF");
    stop::send_wm_close(&StopTarget::from(&child)).expect("an exited child is answered Ok");
}
