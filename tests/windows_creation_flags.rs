//! Windows: a creation-flag intent reaches the child through the sync and the async API.

#[cfg(windows)]
use std::net::TcpListener;
#[cfg(all(windows, feature = "tokio"))]
use std::net::TcpStream;
#[cfg(windows)]
use windows::Win32::System::Console::SetConsoleCtrlHandler;

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
use common::{read_report_line, report_field, testbin};

#[cfg(windows)]
/// Which API a leg spawns through.
#[derive(Clone, Copy, Debug)]
enum Api {
    Sync,
    #[cfg(feature = "tokio")]
    Async,
}

#[cfg(windows)]
/// The one flag intent a leg asks for. An enum rather than a closure because the sync and async
/// `Command` types share no trait, and widening the builder's accessors so one closure could
/// serve both is a public-API decision this item does not own.
#[derive(Clone, Copy, Debug)]
enum Intent {
    None,
    NoWindow,
    Detached,
    /// `new_process_group(true)` on an uncontained spawn.
    Group,
    /// `contain()` alone, which leads a group by default.
    Contained,
    /// `contain()` with `new_process_group(false)`.
    ContainedWithoutGroup,
}

#[cfg(windows)]
impl Intent {
    /// What the child's `ctrl_c_ignored` field must read: `CREATE_NEW_PROCESS_GROUP` makes a child
    /// ignore Ctrl+C, except together with `CREATE_NEW_CONSOLE` (measured on build 26100), which no
    /// intent here asks for.
    fn ctrl_c_ignored(self) -> &'static str {
        match self {
            Intent::Group | Intent::Contained => "1",
            Intent::None | Intent::NoWindow | Intent::Detached | Intent::ContainedWithoutGroup => "0",
        }
    }
}

#[cfg(windows)]
/// What a probe saw: the child's own report, and what `terminate()` answered once the report was in, the
/// child stopping by the direct send. The answer is what the child's RECORDED console facts decide: `Ok` when they say it leads a group
/// (the break was sent to it), `Unsupported` when they say it leads none. The report's `ctrl_c_ignored`
/// is what the OS got.
struct Probed {
    report: String,
    terminate: Result<(), cosca::stop::StopError>,
}

#[cfg(windows)]
/// Spawn a `report-console-identity` child through `api`, read its report, `terminate()` it, tear
/// it down, and return what was seen.
///
/// [`Intent::ctrl_c_ignored`] is checked before `terminate()`: on a console the child shares, a break
/// sent to a pid that leads no group reaches the caller.
fn probe(api: Api, intent: Intent) -> Probed {
    // A child inherits an ignored Ctrl+C, so without this the bit of a child that leads no group would
    // depend on who started the test run.
    // SAFETY: a null routine clears this process's ignore; no preconditions.
    unsafe { SetConsoleCtrlHandler(None, false) }.expect("stop ignoring Ctrl+C");

    let check_report = |report: &str| {
        assert_eq!(
            report_field(report, "ctrl_c_ignored"),
            intent.ctrl_c_ignored(),
            "{api:?}: the OS did not get the group flag as {intent:?} has it: {report}"
        );
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind report listener");
    let addr = listener.local_addr().unwrap().to_string();
    let me = std::process::id().to_string();
    let argv = [testbin(), "report-console-identity", &addr, &me];

    match api {
        Api::Sync => {
            let mut cmd = common::command(common::Console::Asked);
            cmd.args(argv);
            match intent {
                Intent::None => {}
                Intent::NoWindow => {
                    cmd.no_window();
                }
                Intent::Detached => {
                    cmd.detached();
                }
                Intent::Group => {
                    cmd.new_process_group(true);
                }
                Intent::Contained => {
                    cmd.contain();
                }
                Intent::ContainedWithoutGroup => {
                    cmd.contain().new_process_group(false);
                }
            }
            cmd.env(common::ACK_ENV, "1");
            // The recorded facts decide the direct send: the default asks the proxy for a child that
            // leads no group.
            cmd.graceful_stop(cosca::stop::send_ctrl_break_to_group);
            let mut child = cmd.spawn().expect("spawn creation-flag probe child");
            let sock = common::accept_or_die(&listener, &mut child);
            let report = read_report_line(&sock);
            check_report(&report);
            let terminate = child.terminate();
            drop(sock);
            let _ = child.kill();
            child.wait().expect("reap creation-flag probe child");
            Probed { report, terminate }
        }
        #[cfg(feature = "tokio")]
        Api::Async => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build a current-thread runtime");
            rt.block_on(async {
                listener
                    .set_nonblocking(true)
                    .expect("set the listener nonblocking for tokio");
                let listener = ::tokio::net::TcpListener::from_std(listener).expect("wrap the listener for tokio");
                let mut cmd = common::tokio_command(common::Console::Asked);
                cmd.args(argv);
                match intent {
                    Intent::None => {}
                    Intent::NoWindow => {
                        cmd.no_window();
                    }
                    Intent::Detached => {
                        cmd.detached();
                    }
                    Intent::Group => {
                        cmd.new_process_group(true);
                    }
                    Intent::Contained => {
                        cmd.contain();
                    }
                    Intent::ContainedWithoutGroup => {
                        cmd.contain().new_process_group(false);
                    }
                }
                cmd.env(common::ACK_ENV, "1");
                cmd.graceful_stop(|target| Box::pin(cosca::tokio::stop::send_ctrl_break_to_group(target)));
                let mut child = cmd.spawn().await.expect("spawn async creation-flag probe child");
                let sock = common::accept_or_die_async(&listener, &mut child).await;
                let report = read_report_line(&sock);
                check_report(&report);
                let terminate = child.terminate().await;
                drop(sock);
                let _ = child.kill();
                child.wait().await.expect("reap async creation-flag probe child");
                Probed { report, terminate }
            })
        }
    }
}

#[cfg(windows)]
fn assert_no_window(api: Api) {
    let report = probe(api, Intent::NoWindow).report;
    assert_eq!(
        report_field(&report, "console"),
        "1",
        "{api:?}: suppression still leaves a console: {report}"
    );
    assert_eq!(
        report_field(&report, "sees_caller"),
        "0",
        "{api:?} dropped the window-suppression request: {report}"
    );
}

#[cfg(windows)]
fn assert_detached(api: Api) {
    let report = probe(api, Intent::Detached).report;
    // A MEASURED absence, so a broken probe reports `?` and fails rather than passing.
    assert_eq!(
        report_field(&report, "console"),
        "0",
        "{api:?} dropped the detach request: {report}"
    );
}

#[cfg(windows)]
/// A group, asked for or given by containment, reaches both the OS and the child's recorded console facts
/// through `api`: the child ignores Ctrl+C, and the facts say it leads a group, so `terminate()` sends
/// the break to it.
fn assert_group(api: Api, intent: Intent) {
    let probed = probe(api, intent);
    probed
        .terminate
        .unwrap_or_else(|e| panic!("{api:?} recorded no process group for {intent:?}: {e:?}"));
}

#[cfg(windows)]
/// `terminate` is the refusal for a child whose recorded facts say it leads no group: nothing sent, the
/// setter named.
fn assert_refused(api: Api, terminate: Result<(), cosca::stop::StopError>) {
    let err = terminate.expect_err("a child that leads no group must be refused the group break");
    common::assert_refused_for_no_group(err.error());
    assert_eq!(
        err.outcome(),
        cosca::stop::SendOutcome::NotSent,
        "{api:?}: the refusal sent nothing"
    );
}

#[cfg(windows)]
/// `new_process_group(false)` reaches both the OS and the child's recorded console facts through
/// `api` on a contained spawn, which leads a group by default: the child does not ignore Ctrl+C, and
/// the facts say none.
fn assert_no_group(api: Api) {
    let probed = probe(api, Intent::ContainedWithoutGroup);
    assert_refused(api, probed.terminate);
}

#[cfg(windows)]
/// An uncontained child not asked to lead a group shares the caller's console and leads no group, by the
/// OS's account and by the recorded facts.
fn assert_plain_control(api: Api) {
    let probed = probe(api, Intent::None);
    assert_eq!(
        report_field(&probed.report, "sees_caller"),
        "1",
        "{api:?} control: a plain child shares OUR console: {}",
        probed.report
    );
    assert_refused(api, probed.terminate);
}

#[cfg(windows)]
#[skuld::test]
fn no_window_reaches_the_child_via_sync() {
    assert_no_window(Api::Sync);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn no_window_reaches_the_child_via_async() {
    assert_no_window(Api::Async);
}

#[cfg(windows)]
#[skuld::test]
fn detached_reaches_the_child_via_sync() {
    assert_detached(Api::Sync);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn detached_reaches_the_child_via_async() {
    assert_detached(Api::Async);
}

#[cfg(windows)]
#[skuld::test]
fn a_child_given_a_process_group_is_sent_the_break_via_sync() {
    assert_group(Api::Sync, Intent::Group);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_child_given_a_process_group_is_sent_the_break_via_async() {
    assert_group(Api::Async, Intent::Group);
}

#[cfg(windows)]
#[skuld::test]
fn a_contained_child_leads_a_process_group_by_default_via_sync() {
    assert_group(Api::Sync, Intent::Contained);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_contained_child_leads_a_process_group_by_default_via_async() {
    assert_group(Api::Async, Intent::Contained);
}

#[cfg(windows)]
#[skuld::test]
fn a_contained_child_without_a_process_group_is_refused_the_break_via_sync() {
    assert_no_group(Api::Sync);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_contained_child_without_a_process_group_is_refused_the_break_via_async() {
    assert_no_group(Api::Async);
}

#[cfg(windows)]
/// The control legs: "not in our console" is also what a child that failed to register would look
/// like.
#[skuld::test]
fn a_plain_child_joins_the_callers_console_via_sync() {
    assert_plain_control(Api::Sync);
}

#[cfg(windows)]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_plain_child_joins_the_callers_console_via_async() {
    assert_plain_control(Api::Async);
}

#[cfg(windows)]
/// A contained child the async API spawns with `no_window` gets
/// a console of its own, as the child itself reports, while a plain one shares ours.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_async_no_window_contained_child_gets_a_console_of_its_own() {
    let (listener, addr) = common::bind_async_listener();
    let me = std::process::id().to_string();

    async fn spawn_one(
        listener: &::tokio::net::TcpListener,
        addr: &str,
        me: &str,
        hidden: bool,
    ) -> (cosca::tokio::Child, TcpStream, String) {
        let mut cmd = common::tokio_command(common::Console::Asked);
        cmd.args([testbin(), "report-console-identity", addr, me])
            .env(common::ACK_ENV, "1")
            .contain();
        if hidden {
            cmd.no_window();
        }
        let mut child = cmd.spawn().await.expect("spawn contained async child");
        let sock = common::accept_or_die_async(listener, &mut child).await;
        let report = read_report_line(&sock);
        (child, sock, report)
    }

    let (plain, plain_sock, plain_report) = spawn_one(&listener, &addr, &me, false).await;
    assert_eq!(
        report_field(&plain_report, "sees_caller"),
        "1",
        "a plain contained child shares OUR console: {plain_report}"
    );
    assert!(
        cosca::StopTarget::from(&plain).leads_group_on_our_console(),
        "cosca recorded the plain child as leading a group on our console"
    );
    let (hidden, hidden_sock, hidden_report) = spawn_one(&listener, &addr, &me, true).await;
    assert_eq!(
        report_field(&hidden_report, "sees_caller"),
        "0",
        "the async spawn must read the composed word: {hidden_report}"
    );
    assert!(
        !cosca::StopTarget::from(&hidden).leads_group_on_our_console(),
        "cosca recorded the hidden child as outside our console"
    );

    for (mut child, sock) in [(plain, plain_sock), (hidden, hidden_sock)] {
        drop(sock);
        let _ = child.kill_tree().await;
        child.wait().await.expect("reap");
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(windows)]
    common::install_log_capture();
    test_harness::run_suite()
}
