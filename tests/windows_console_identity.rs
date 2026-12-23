//! Windows: which console does a child get under each creation flag, measured BY THE CHILD.
//!
//! Console registration is not synchronous with `CreateProcess` returning, so a parent that
//! enumerates its own console list immediately after spawning reads "absent" for every flag
//! word — including one with no detaching flag at all. Every membership fact here is therefore
//! reported by the child about itself, after it has written its report line, so it is provably
//! running and registered. Do not "simplify" this into a parent-side enumeration.
//!
//! The matrix is discriminating because of its control leg: the no-flags row asserts the
//! caller's pid IS in the child's list, under the identical handshake as every absence below.

#[cfg(windows)]
use std::net::{TcpListener, TcpStream};

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
/// Raw winbase.h values.
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
/// A running `report-console-identity` child plus the report line it wrote. The child blocks on
/// the same socket until [`Probe::end`] closes it, so every field describes a LIVE process.
struct Probe {
    child: common::RawChild,
    sock: TcpStream,
    report: String,
}

#[cfg(windows)]
impl Probe {
    fn field(&self, key: &str) -> &str {
        field(&self.report, key)
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn end(self) {
        drop(self.sock);
        let _ = self.child.kill();
        self.child.wait().expect("reap identity probe child");
    }
}

#[cfg(windows)]
use common::{
    escape_report_field as escape_field, read_report_line, report_field as field,
    test_groups::{default_terminal, Group},
    try_read_report_line, Target as _,
};

#[cfg(windows)]
/// Bind a report listener, spawn `exe` in `report-console-identity` mode with exactly `flags`
/// through a RAW `CreateProcessW`, and read the one
/// report line the child writes before it blocks.
fn probe_raw(exe: &str, argv_head: &[&str], flags: u32) -> Probe {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind report listener");
    let addr = listener.local_addr().unwrap().to_string();
    let me = std::process::id().to_string();
    let args: Vec<&str> = argv_head
        .iter()
        .copied()
        .chain(["report-console-identity", addr.as_str(), me.as_str()])
        .collect();
    // `Asked`: the flag word is the subject, so no `CREATE_NO_WINDOW` joins it; a new console it
    // asks for opens no window, as `spawn_locked_raw` hides it.
    let mut child = common::spawn_locked_raw(
        exe,
        &args,
        &[(common::ACK_ENV, "1")],
        flags,
        common::console_flags::Console::Asked,
    )
    .expect("spawn identity probe child");
    let sock = common::accept_or_die(&listener, &mut child);
    let report = read_report_line(&sock);
    Probe { child, sock, report }
}

#[cfg(windows)]
/// The CONTROL leg. A console-subsystem child spawned with no flags joins the caller's console,
/// and reports the caller's own pid in its list. Every `sees_caller=0` below is discriminating
/// only because this one reads `1` under identical timing — a timing artefact, a wrong argv
/// index or a broken probe fails here first.
#[skuld::test]
fn plain_child_joins_the_callers_console() {
    let p = probe_raw(env!("CARGO_BIN_EXE_cosca_testbin"), &[], 0);
    assert_eq!(
        p.field("console"),
        "1",
        "a plain console child has a console: {}",
        p.report
    );
    assert_eq!(
        p.field("sees_caller"),
        "1",
        "a plain console child shares OUR console: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// `CREATE_NO_WINDOW` gives the child its OWN (windowless) console — it does not merely hide a
/// window. That is what takes such a child out of reach of an in-process console-group signal.
#[skuld::test]
fn no_window_child_gets_its_own_console() {
    let p = probe_raw(env!("CARGO_BIN_EXE_cosca_testbin"), &[], CREATE_NO_WINDOW);
    assert_eq!(
        p.field("console"),
        "1",
        "CREATE_NO_WINDOW still gives a console: {}",
        p.report
    );
    assert_eq!(
        p.field("sees_caller"),
        "0",
        "CREATE_NO_WINDOW's console is not ours: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// `DETACHED_PROCESS`: no console at all. A MEASURED absence (`0`), not the probe-failure token
/// (`?`), so a broken probe fails this rather than satisfying it.
#[skuld::test]
fn detached_child_gets_no_console() {
    let p = probe_raw(env!("CARGO_BIN_EXE_cosca_testbin"), &[], DETACHED_PROCESS);
    assert_eq!(p.field("console"), "0", "a detached child has no console: {}", p.report);
    p.end();
}

#[cfg(windows)]
/// Adding `CREATE_NO_WINDOW` to `DETACHED_PROCESS` changes nothing: no console either way. The
/// value differs from the `CREATE_NO_WINDOW`-only row's `1`, which is what makes this row
/// carry information rather than repeat the row above.
#[skuld::test]
fn detached_plus_no_window_behaves_as_detached() {
    let p = probe_raw(
        env!("CARGO_BIN_EXE_cosca_testbin"),
        &[],
        DETACHED_PROCESS | CREATE_NO_WINDOW,
    );
    assert_eq!(
        p.field("console"),
        "0",
        "detached wins over window suppression: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// The non-skipping guard: if a lane ever runs this suite without a console, every `sees_caller=0`
/// above would be satisfied by there being no console to be in. This says so in one line rather
/// than leaving the control leg to imply it.
#[skuld::test]
fn caller_has_a_console_to_be_measured_against() {
    assert_eq!(
        common::in_our_console(std::process::id()),
        Some(true),
        "this test process must have a console, else every membership row here is vacuous"
    );
}

#[cfg(windows)]
/// `CREATE_NEW_CONSOLE` gives the child its own console too, and a window it has starts hidden:
/// `spawn_locked_raw` passes `SW_HIDE`, so a test run opens no window. A session with no
/// interactive desktop gives the console no window (`hwnd=0`), so `visible` is checked only where
/// there is one.
#[skuld::test]
fn new_console_child_gets_its_own_console() {
    let p = probe_raw(env!("CARGO_BIN_EXE_cosca_testbin"), &[], CREATE_NEW_CONSOLE);
    assert_eq!(
        p.field("console"),
        "1",
        "a new console is still a console: {}",
        p.report
    );
    assert_eq!(p.field("sees_caller"), "0", "the new console is not ours: {}", p.report);
    if p.field("hwnd") == "1" {
        assert_eq!(
            p.field("visible"),
            "0",
            "the new console's window starts hidden: {}",
            p.report
        );
    }
    p.end();
}

#[cfg(windows)]
/// Console membership is NOT a function of the creation-flag word. A GUI-subsystem image with no
/// flags at all gets no console, where the console-subsystem control in this same file gets one
/// and joins ours. This is the loud-failure guard behind the shipped rustdoc's one-directional
/// wording: absence of a detaching flag establishes nothing.
#[skuld::test]
fn a_gui_subsystem_child_never_joins_the_callers_console() {
    let p = probe_raw(env!("CARGO_BIN_EXE_cosca_testbin_gui"), &[], 0);
    assert_eq!(
        p.field("console"),
        "0",
        "a windows-subsystem image gets no console: {}",
        p.report
    );
    assert_eq!(
        p.field("sees_caller"),
        "?",
        "with no console there is no list to be in: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// Windows reports SUCCESS for a console control event that reaches nobody, so the return value
/// is evidence in neither direction. The child's own `sees_caller=0` is the structural proof the
/// event cannot arrive on this route — no timing, and no betting on how long a non-delivery takes.
#[skuld::test]
fn ctrl_break_reports_success_for_a_child_outside_our_console() {
    use windows::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};

    let p = probe_raw(
        env!("CARGO_BIN_EXE_cosca_testbin"),
        &[],
        CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
    );
    assert_eq!(
        p.field("sees_caller"),
        "0",
        "the child must be provably outside our console: {}",
        p.report
    );
    // SAFETY: standard Win32 call; the live `RawChild` pins the pid.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, p.pid()) };
    assert!(
        sent.is_ok(),
        "Win32 reports success for an undeliverable CTRL_BREAK: {sent:?}"
    );
    p.end();
}

#[cfg(windows)]
/// Only the raw `CreateProcessW` backend can give a child an `argv[0]` that differs from the
/// image it loaded, so the escaping of `argv[0]` is how later tasks prove which backend ran.
/// Pinned here, at the mode that emits it: a plain std spawn's `argv[0]` IS the image path.
#[skuld::test]
fn the_report_escapes_argv0_so_a_spaced_path_cannot_split_the_record() {
    let exe = env!("CARGO_BIN_EXE_cosca_testbin");
    let p = probe_raw(exe, &[], 0);
    assert_eq!(
        p.field("argv0"),
        escape_field(exe),
        "argv0 is the image path, escaped: {}",
        p.report
    );
    assert!(
        !p.field("argv0").contains(char::is_whitespace),
        "an escaped field is one whitespace-free token: {}",
        p.report
    );
    p.end();
}

// ===== cosca's own spawn paths =====

#[cfg(windows)]
/// A running cosca-spawned `report-console-identity` child plus its report line. Argv-only, so
/// it routes to the **std** backend: an `executable()` or any fd >= 3 would route to the raw
/// `CreateProcessW` one instead, and the existing testbin idiom uses `executable()` — so a test
/// written in the house style would silently leave the std path unproven.
struct CoscaProbe {
    // Before `child`, so a failed assertion closes it first: the child's drop then ends it whatever
    // its kill does, instead of waiting on a child still blocked on this socket.
    sock: TcpStream,
    child: cosca::Child,
    report: String,
}

#[cfg(windows)]
impl CoscaProbe {
    fn field(&self, key: &str) -> &str {
        field(&self.report, key)
    }

    fn end(self) {
        drop(self.sock);
        let _ = self.child.kill_tree();
        self.child.wait().expect("reap cosca identity probe child");
    }
}

#[cfg(windows)]
/// Spawn the testbin through `cosca::Command` with the image path as `argv[0]`, apply
/// `configure`, and read the one report line.
fn probe_cosca(configure: impl FnOnce(&mut cosca::Command)) -> CoscaProbe {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind report listener");
    let addr = listener.local_addr().unwrap().to_string();
    let me = std::process::id().to_string();
    let mut cmd = common::command(common::Console::Asked);
    cmd.args([
        env!("CARGO_BIN_EXE_cosca_testbin"),
        "report-console-identity",
        addr.as_str(),
        me.as_str(),
    ]);
    cmd.env(common::ACK_ENV, "1");
    configure(&mut cmd);
    let mut child = cmd.spawn().expect("spawn cosca identity probe child");
    let sock = common::accept_or_die(&listener, &mut child);
    let report = read_report_line(&sock);
    CoscaProbe { sock, child, report }
}

#[cfg(windows)]
/// `no_window()` reaches the child on the std backend — the path most spawns take.
#[skuld::test]
fn cosca_no_window_child_gets_its_own_console_on_the_std_path() {
    let p = probe_cosca(|c| {
        c.contain().no_window();
    });
    assert_eq!(p.field("console"), "1", "still a console, just not ours: {}", p.report);
    assert_eq!(
        p.field("sees_caller"),
        "0",
        "the suppressed child got a console of its own: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// The same on an UNCONTAINED spawn, which is the branch `prepare` returns from before it ever
/// reaches its Windows work — so a composition placed inside the containment branch drops the
/// caller's word here and nowhere else.
#[skuld::test]
fn cosca_uncontained_raw_flags_reach_the_child() {
    let p = probe_cosca(|c| {
        c.no_window();
    });
    assert_eq!(
        p.field("sees_caller"),
        "0",
        "an uncontained spawn must carry the caller's flags too: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// The control for both of the above, through the identical `cosca::Command` path with no flag
/// methods called. A red result here would mean the harness broke, not the feature.
#[skuld::test]
fn a_plain_cosca_child_still_joins_the_callers_console() {
    let p = probe_cosca(|_| {});
    assert_eq!(
        p.field("sees_caller"),
        "1",
        "a plain cosca child shares OUR console: {}",
        p.report
    );
    p.end();
}

#[cfg(windows)]
/// The recorded route (`leads_group_on_our_console`) must be derived from the word cosca actually
/// composed, not from the containment half of it: a hidden child has no in-process route, and
/// reporting one for it tells the caller the opposite.
///
/// The two children are what make this discriminate. A derivation reading only the containment
/// half reports a route for both, so the second assertion fails; a hardcoded `false` fails the
/// first.
#[skuld::test]
fn a_no_window_contained_child_reports_no_in_process_route() {
    use cosca::StopTarget;

    let plain = probe_cosca(|c| {
        c.contain();
    });
    assert!(
        StopTarget::from(&plain.child).leads_group_on_our_console(),
        "a contained child leads a group in OUR console"
    );
    let hidden = probe_cosca(|c| {
        c.contain().no_window();
    });
    assert!(
        !StopTarget::from(&hidden.child).leads_group_on_our_console(),
        "a hidden child's group is in a console of its own"
    );
    plain.end();
    hidden.end();
}

// ===== new_console() =====

#[cfg(windows)]
/// A desktop made for this test on this process's window station, for the console helper. A window the classic
/// console host opens here is not on the screen. A `new_console()` child's window may still show there: Windows
/// hands a new console to the user's default terminal even from here (the `DEFAULT_TERMINAL` group). Whether the
/// window is visible is not tested.
struct HiddenDesktop {
    handle: windows::Win32::System::StationsAndDesktops::HDESK,
    path: String,
}

#[cfg(windows)]
impl HiddenDesktop {
    fn create() -> HiddenDesktop {
        use windows::core::{HSTRING, PCWSTR};
        use windows::Win32::Foundation::{GENERIC_ALL, HANDLE};
        use windows::Win32::System::StationsAndDesktops::{
            CreateDesktopW, GetProcessWindowStation, GetUserObjectInformationW, DESKTOP_CONTROL_FLAGS, UOI_NAME,
        };

        // SAFETY: the process's own station handle, which is not closed; `buf` is a live buffer of the
        // size passed.
        let station = unsafe {
            let station = GetProcessWindowStation().expect("this process's window station");
            let mut buf = [0u16; 256];
            GetUserObjectInformationW(
                HANDLE(station.0),
                UOI_NAME,
                Some(buf.as_mut_ptr().cast()),
                size_of_val(&buf) as u32,
                None,
            )
            .expect("read the station's name");
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        };
        let name = format!("cosca-test-{}", std::process::id());
        // SAFETY: a NUL-terminated name; no device, mode or security attributes. The handle is closed by
        // `drop`.
        let handle = unsafe {
            CreateDesktopW(
                &HSTRING::from(name.as_str()),
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                GENERIC_ALL.0,
                None,
            )
        }
        .expect("create a desktop");
        HiddenDesktop {
            handle,
            path: format!("{station}\\{name}"),
        }
    }
}

#[cfg(windows)]
impl Drop for HiddenDesktop {
    fn drop(&mut self) {
        // SAFETY: the handle `create` made, closed once.
        let closed = unsafe { windows::Win32::System::StationsAndDesktops::CloseDesktop(self.handle) };
        if !std::thread::panicking() {
            closed.expect("close the desktop");
        }
    }
}

#[cfg(windows)]
/// The helper (`spawn-console-child`) started on `desktop`, with `how`, `console` and `streams` as the mode
/// takes them and `child_argv` for the child it runs. The helper's own console is windowless.
fn start_console_helper(
    desktop: &HiddenDesktop,
    how: &str,
    console: &str,
    streams: &str,
    child_argv: &[&str],
    stdio: common::RawStdio<'_>,
) -> common::RawChild {
    let args: Vec<&str> = ["spawn-console-child", how, console, streams]
        .into_iter()
        .chain(child_argv.iter().copied())
        .collect();
    common::spawn_locked_raw_with(
        env!("CARGO_BIN_EXE_cosca_testbin"),
        &args,
        &[(common::ACK_ENV, "1")],
        0,
        common::console_flags::Console::Hidden,
        common::RawOptions {
            stdio,
            desktop: Some(std::ffi::OsStr::new(&desktop.path)),
            ..Default::default()
        },
    )
    .expect("start the console helper on the hidden desktop")
}

#[cfg(windows)]
/// What a `report-console-identity` child says about itself when the helper runs it as `console` through
/// `how`, with `streams` for its standard streams. The helper's pid is the caller the child looks for in its
/// console list. The helper starts on the null device with a console of its own. Unless `streams` is `given`,
/// it then puts handles it opened as `CONIN$` and `CONOUT$` in its standard handles, as Git Bash does for the
/// programs it starts; `given` leaves the handles its console gave it.
fn console_report(how: &str, console: &str, streams: &str) -> String {
    let desktop = HiddenDesktop::create();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind report listener");
    let addr = listener.local_addr().unwrap().to_string();
    let mut helper = start_console_helper(
        &desktop,
        how,
        console,
        streams,
        &["report-console-identity", addr.as_str(), "{parent}"],
        common::RawStdio::Null,
    );
    let sock = common::accept_or_die(&listener, &mut helper);
    let report = match try_read_report_line(&sock) {
        Ok(report) => report,
        Err(e) => {
            let peer = sock.peer_addr();
            let state = if helper.has_exited() {
                "had ended"
            } else {
                "was still running"
            };
            // Nothing orders the helper's exit before this failure. A child that still runs waits on one of these
            // two, so closing them ends it, and the helper after it.
            drop((sock, listener));
            // The helper exits with the child's code. 0xC000013A: the child's console was closed, e.g. by a terminal
            // window. 0x65: the child panicked.
            let code = helper.wait().expect("reap the helper");
            panic!(
                "read report line from {peer:?}: {e}; the helper {state} when the read failed, and its exit code is \
                 {code:#X}"
            );
        }
    };
    // The child leaves when the socket closes, and the helper with it.
    drop(sock);
    assert_eq!(helper.wait().expect("reap the helper"), 0, "the child ended cleanly");
    report
}

#[cfg(windows)]
/// `new_console()` gives the child a console that is not its spawner's, with a window, and that console's
/// standard streams, through each of the four spawn shapes, whether the spawner's handles were opened by name
/// (`inherit`) or given by its console (`given`). Mutants: the word carries `CREATE_NO_WINDOW` in place of
/// `CREATE_NEW_CONSOLE` (no window) or never carries it; the spawner's inherited handles are passed on, and
/// those it opened as `CONIN$` and `CONOUT$` are dead in the child; a console end is replaced with the null
/// device (the `given` case's own). It needs an interactive window station, where a console gets a window:
/// every lane that runs it has one (the WM_CLOSE tests assert it on CI), and a service's has none.
fn assert_new_console(how: &str, streams: &str) {
    let report = console_report(how, "new", streams);
    assert_eq!(
        field(&report, "console"),
        "1",
        "{how}: a new console is a console: {report}"
    );
    assert_eq!(
        field(&report, "sees_caller"),
        "0",
        "{how}: the new console is not the spawner's: {report}"
    );
    assert_eq!(
        field(&report, "hwnd"),
        "1",
        "{how}: a new console has a window, unlike one made with CREATE_NO_WINDOW (on an interactive window station): {report}"
    );
    assert_eq!(
        field(&report, "stdio"),
        "console,console,console",
        "{how}: the streams are the new console's: {report}"
    );
}

#[cfg(windows)]
/// The control: the same helper and child without `new_console()` share the helper's console, so the
/// `sees_caller=0` above is the flag's doing and not the harness's, and the streams are the shared console's.
/// Mutant: an inherited console handle is dropped whatever the flag.
fn assert_plain_shares_the_console(how: &str) {
    let report = console_report(how, "plain", "inherit");
    assert_eq!(
        field(&report, "sees_caller"),
        "1",
        "{how}: without new_console() the child shares the spawner's console: {report}"
    );
    assert_eq!(
        field(&report, "stdio"),
        "console,console,console",
        "{how}: without new_console() the child gets the spawner's console streams: {report}"
    );
}

#[cfg(windows)]
#[skuld::test]
fn new_console_gives_the_child_its_own_console_via_sync_argv(#[fixture(default_terminal)] _group: &Group) {
    assert_new_console("sync", "inherit");
}

#[cfg(windows)]
#[skuld::test]
fn new_console_gives_the_child_its_own_console_via_sync_executable(#[fixture(default_terminal)] _group: &Group) {
    assert_new_console("sync-raw", "inherit");
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
fn new_console_gives_the_child_its_own_console_via_async_argv(#[fixture(default_terminal)] _group: &Group) {
    assert_new_console("async", "inherit");
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
fn new_console_gives_the_child_its_own_console_via_async_executable(#[fixture(default_terminal)] _group: &Group) {
    assert_new_console("async-raw", "inherit");
}

#[cfg(windows)]
#[skuld::test]
fn new_console_replaces_the_handles_the_spawners_console_gave_it_via_sync_argv(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_new_console("sync", "given");
}

#[cfg(windows)]
#[skuld::test]
fn new_console_replaces_the_handles_the_spawners_console_gave_it_via_sync_executable(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_new_console("sync-raw", "given");
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
fn new_console_replaces_the_handles_the_spawners_console_gave_it_via_async_argv(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_new_console("async", "given");
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
fn new_console_replaces_the_handles_the_spawners_console_gave_it_via_async_executable(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_new_console("async-raw", "given");
}

#[cfg(windows)]
#[skuld::test]
fn a_child_without_new_console_shares_the_spawners_console_via_sync_argv() {
    assert_plain_shares_the_console("sync");
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
fn a_child_without_new_console_shares_the_spawners_console_via_async_argv() {
    assert_plain_shares_the_console("async");
}

#[cfg(windows)]
/// A stream the command gives a pipe is the pipe, and the streams it leaves inherited are the new console's:
/// one pipe neither loses the others' console nor brings back the dead copies. Mutants: every inherited
/// stream is dropped when any is configured, or none is.
fn assert_mixed_streams(how: &str) {
    let report = console_report(how, "new", "mixed");
    assert_eq!(
        field(&report, "stdio"),
        "console,pipe,console",
        "{how}: stdout is the pipe, the others the new console's: {report}"
    );
}

#[cfg(windows)]
#[skuld::test]
fn a_new_console_childs_other_streams_stay_its_consoles_beside_a_pipe_via_sync_argv(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_mixed_streams("sync");
}

#[cfg(windows)]
#[skuld::test]
fn a_new_console_childs_other_streams_stay_its_consoles_beside_a_pipe_via_sync_executable(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_mixed_streams("sync-raw");
}

#[cfg(windows)]
/// A merge copies the end it names after the new console's rule ran, so stderr merged onto an inherited
/// stdout is the new console's too. Mutant: the rule runs after the merges, so stderr keeps the dead copy.
#[skuld::test]
fn a_stream_merged_onto_a_new_consoles_stream_is_its_console_too_via_sync_executable(
    #[fixture(default_terminal)] _group: &Group,
) {
    let report = console_report("sync-raw", "new", "merged");
    assert_eq!(
        field(&report, "stdio"),
        "pipe,console,console",
        "stdin is the pipe, stdout and the stream merged onto it the new console's: {report}"
    );
}

#[cfg(windows)]
/// Whether the child leads a process group that a Ctrl+Break to its pid reaches, as the child measures it:
/// `1` for a group, `0` for none.
fn assert_group(how: &str, console: &str, expected: &str, why: &str) {
    let report = console_report(how, console, "inherit");
    assert_eq!(field(&report, "group"), expected, "{how}: {why}: {report}");
}

#[cfg(windows)]
/// `new_process_group(true)` beside `new_console()` gives the child a group: Windows documents the flag as
/// ignored there, and measured it is not. Mutant: the group bit is dropped beside a new console.
#[skuld::test]
fn a_new_console_child_with_a_process_group_leads_one_via_sync_argv(#[fixture(default_terminal)] _group: &Group) {
    assert_group("sync", "new-group", "1", "the group was asked for");
}

#[cfg(windows)]
#[skuld::test]
fn a_new_console_child_with_a_process_group_leads_one_via_sync_executable(#[fixture(default_terminal)] _group: &Group) {
    assert_group("sync-raw", "new-group", "1", "the group was asked for");
}

#[cfg(windows)]
/// `new_console()` alone gives no group. Mutant: the group bit is always set beside a new console.
#[skuld::test]
fn a_new_console_child_without_a_process_group_leads_none_via_sync_argv(#[fixture(default_terminal)] _group: &Group) {
    assert_group("sync", "new", "0", "no group was asked for");
}

#[cfg(windows)]
#[skuld::test]
fn a_new_console_child_without_a_process_group_leads_none_via_sync_executable(
    #[fixture(default_terminal)] _group: &Group,
) {
    assert_group("sync-raw", "new", "0", "no group was asked for");
}

#[cfg(windows)]
/// The line `echo-argv marker` writes to its stdout, read from the pipe that is the helper's stdout, when
/// the helper runs the child as `console`.
fn stdout_line(how: &str, console: &str) -> String {
    use std::io::BufRead as _;
    use std::os::windows::io::AsHandle as _;

    let desktop = HiddenDesktop::create();
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    let helper = start_console_helper(
        &desktop,
        how,
        console,
        "piped",
        &["echo-argv", "marker"],
        common::RawStdio::Given {
            stdin: None,
            output: writer.as_handle(),
        },
    );
    // The helper and its child hold the only write ends that are left, so the read ends with them.
    drop(writer);
    let mut line = String::new();
    std::io::BufReader::new(reader)
        .read_line(&mut line)
        .expect("read the child's stdout");
    assert_eq!(helper.wait().expect("reap the helper"), 0);
    line
}

#[cfg(windows)]
#[skuld::test]
fn a_new_console_childs_inherited_stdout_is_its_spawners_via_sync_argv(#[fixture(default_terminal)] _group: &Group) {
    assert_eq!(stdout_line("sync", "new").trim_end(), "marker");
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(windows)]
    common::install_log_capture();
    test_harness::run_suite()
}
