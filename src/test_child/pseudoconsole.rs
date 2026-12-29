//! A pseudoconsole a test made, and a child for it that reports what it sees. A pseudoconsole's console host
//! shows no window.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::windows::io::{AsRawHandle as _, RawHandle};
use std::sync::mpsc::{channel, Receiver};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, COORD, HPCON};

use super::{accept_or_die, ack, fixture_argv, Console, IDENTITY_READ};
use crate::RawPseudoConsole;

/// A pseudoconsole, its input, and a thread that reads its output until the console host ends: a host whose
/// output nobody reads can block, and its close with it. Declare it before the children on it, so that it closes
/// after they are gone.
pub(crate) struct Pseudoconsole {
    console: HPCON,
    input: std::io::PipeWriter,
    output: Receiver<Vec<u8>>,
    seen: Vec<u8>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Pseudoconsole {
    pub(crate) fn open() -> Pseudoconsole {
        Pseudoconsole::open_unread_until(channel().1)
    }

    /// [`open`](Self::open), with nobody reading the output until `reading` gets a message or loses its sender.
    pub(crate) fn open_unread_until(reading: Receiver<()>) -> Pseudoconsole {
        let (host_input, input) = std::io::pipe().expect("the input pipe");
        let (mut host_output, output) = std::io::pipe().expect("the output pipe");
        // SAFETY: both ends are open for the call, which duplicates them for the host.
        let console = unsafe {
            CreatePseudoConsole(
                COORD { X: 120, Y: 40 },
                HANDLE(host_input.as_raw_handle()),
                HANDLE(output.as_raw_handle()),
                0,
            )
        }
        .expect("CreatePseudoConsole");
        // The host has its own copies: with these closed the output ends when the host does.
        drop((host_input, output));
        let (send, output) = channel();
        let reader = std::thread::spawn(move || {
            _ = reading.recv();
            let mut chunk = [0u8; 4096];
            loop {
                match host_output.read(&mut chunk) {
                    Ok(0) => break,
                    // A test that stopped listening still needs the output drained.
                    Ok(n) => _ = send.send(chunk[..n].to_vec()),
                    Err(e) => panic!("read the pseudoconsole's output: {e}"),
                }
            }
        });
        Pseudoconsole {
            console,
            input,
            output,
            seen: Vec::new(),
            reader: Some(reader),
        }
    }

    pub(crate) fn raw(&self) -> RawPseudoConsole {
        self.console.0 as RawPseudoConsole
    }

    /// Types `keys` into the pseudoconsole: `\x03` is Ctrl+C, `\r` is Enter.
    pub(crate) fn type_in(&mut self, keys: &str) {
        self.input.write_all(keys.as_bytes()).expect("type");
    }

    /// Waits until `text` is in the output, and fails if the output ends without it.
    pub(crate) fn wait_for_output(&mut self, text: &str) {
        while !self.seen.windows(text.len()).any(|seen| seen == text.as_bytes()) {
            let Ok(chunk) = self.output.recv() else {
                panic!(
                    "the output ended without {text:?}: {:?}",
                    String::from_utf8_lossy(&self.seen)
                );
            };
            self.seen.extend(chunk);
        }
    }
}

impl Drop for Pseudoconsole {
    fn drop(&mut self) {
        // SAFETY: the pseudoconsole `open` made, closed once.
        unsafe { ClosePseudoConsole(self.console) };
        let read = self.reader.take().expect("joined once").join();
        if !std::thread::panicking() {
            read.expect("the output's reader");
        }
    }
}

// The child =====

/// The `127.0.0.1:<port>` address the child reports to. Its presence also tells the fixture it was re-exec'd
/// deliberately.
const ADDR_ENV: &str = "COSCA_FIXTURE_PSEUDOCONSOLE_ADDR";
/// Set for a child that is to read its CRT descriptor 3.
const READ_FD3_ENV: &str = "COSCA_FIXTURE_PSEUDOCONSOLE_READ_FD3";
/// The value of a file handle of the parent's, which names that file only in a child that inherited it.
const STRAY_ENV: &str = "COSCA_FIXTURE_PSEUDOCONSOLE_STRAY";

const CHILD_TEST: &str = "test_child::pseudoconsole::fixture_pseudoconsole_child";

/// What the child says when its handler receives Ctrl+C.
pub(crate) const CTRL_C: &str = "ctrl-c";

/// What the child says of a descriptor that is not open.
pub(crate) const CLOSED: &str = "closed";

/// What the child `pid` prints on its stdout.
pub(crate) fn mark(pid: u32) -> String {
    format!("mark-of-{pid}-end")
}

/// Prints its [`mark`], and reports over its control socket, a line each: which of its three standard streams are
/// consoles; whether it ignores Ctrl+C; what it read from descriptor 3, or [`CLOSED`]; the file descriptor 3 names; the
/// file the stray handle names. Then the line it reads from its stdin. [`CTRL_C`] comes whenever its handler runs. It
/// leaves when the test releases it.
#[skuld::test]
fn fixture_pseudoconsole_child() {
    use std::io::IsTerminal as _;

    let Some(addr) = std::env::var_os(ADDR_ENV) else {
        return; // picked up by an ordinary suite run: deliberately inert
    };
    let mut sock = ack::connect_control(addr.to_str().expect("utf8 addr")).expect("connect the control socket");
    install_handler(&sock);
    println!("\r\n{}", mark(std::process::id()));

    let kind = |console: bool| if console { "console" } else { "other" };
    let fd3 = std::env::var_os(READ_FD3_ENV).map(|_| crt_handle(3));
    let report = format!(
        "{} {} {}\n{}\n{}\n{}\n{}\n",
        kind(std::io::stdin().is_terminal()),
        kind(std::io::stdout().is_terminal()),
        kind(std::io::stderr().is_terminal()),
        crate::ctrl_c_ignored::ignores_ctrl_c(),
        fd3.map_or(String::new(), |fd3| fd3.map_or(CLOSED.to_owned(), read_all)),
        fd3.flatten().map_or(String::new(), file_of),
        std::env::var(STRAY_ENV).map_or(String::new(), |value| {
            file_of(HANDLE(value.parse::<isize>().expect("a handle value") as RawHandle))
        }),
    );
    sock.write_all(report.as_bytes()).expect("report");

    let mut line = String::new();
    std::io::stdin().read_line(&mut line).expect("read stdin");
    // One write: the handler writes to the same socket.
    sock.write_all(format!("read {}\n", line.trim_end()).as_bytes())
        .expect("report the line");
    _ = sock.read(&mut [0u8; 1]);
    // The handler's copy stays open to the exit, which would reset the connection and lose what was said.
    sock.shutdown(Shutdown::Write).expect("end the report");
}

/// The handle behind the CRT's descriptor `fd`, or `None` if it is not open.
fn crt_handle(fd: i32) -> Option<HANDLE> {
    extern "C" fn ignore(_: *const u16, _: *const u16, _: *const u16, _: u32, _: usize) {}
    #[link(name = "ucrt")]
    unsafe extern "C" {
        fn _set_invalid_parameter_handler(
            handler: Option<extern "C" fn(*const u16, *const u16, *const u16, u32, usize)>,
        ) -> usize;
    }
    // SAFETY: the handler does nothing. The CRT calls it for a descriptor that is not open, and by default ends the
    // process; `get_osfhandle` then answers -1.
    unsafe { _set_invalid_parameter_handler(Some(ignore)) };
    // SAFETY: reads the CRT's descriptor table.
    let handle = unsafe { libc::get_osfhandle(fd) };
    (handle != -1 && handle != -2).then_some(HANDLE(handle as RawHandle))
}

fn read_all(handle: HANDLE) -> String {
    use std::os::windows::io::FromRawHandle as _;
    // SAFETY: the handle of an open descriptor, which stays the CRT's: it is not closed here.
    let mut file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(handle.0) });
    let mut read = String::new();
    file.read_to_string(&mut read).expect("read the descriptor");
    read
}

/// The path of the file that `handle` is open on, or why there is none.
fn file_of(handle: HANDLE) -> String {
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
    let mut path = [0u16; 1024];
    // SAFETY: only a query, which fails for a value that names no handle or no file.
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut path, FILE_NAME_NORMALIZED) } as usize;
    if len == 0 {
        return format!("no file: {:?}", std::io::Error::last_os_error().raw_os_error());
    }
    String::from_utf16_lossy(&path[..len])
}

/// Reports every Ctrl+C and keeps the process running. Whether this process ignores Ctrl+C stays as it was.
fn install_handler(sock: &TcpStream) {
    use std::sync::OnceLock;
    use windows::core::BOOL;
    use windows::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_C_EVENT};

    static SOCK: OnceLock<TcpStream> = OnceLock::new();
    // Runs on a thread of its own, so I/O is fine. It must not panic.
    unsafe extern "system" fn report(event: u32) -> BOOL {
        let (CTRL_C_EVENT, Some(mut sock)) = (event, SOCK.get()) else {
            return BOOL(0);
        };
        BOOL(i32::from(sock.write_all(format!("{CTRL_C}\n").as_bytes()).is_ok()))
    }
    SOCK.set(sock.try_clone().expect("clone the control socket"))
        .expect("one handler per process");
    // SAFETY: installing a console ctrl handler has no preconditions.
    unsafe { SetConsoleCtrlHandler(Some(report), true) }.expect("install the ctrl handler");
}

// The test's side =====

/// What a child is asked besides its streams and its Ctrl+C.
#[derive(Default)]
pub(crate) struct Questions {
    /// What descriptor 3 reads.
    pub(crate) read_fd3: bool,
    /// The file this handle of the test's names in the child.
    pub(crate) stray: Option<RawHandle>,
}

/// What the child said after its start, and the way to hear the rest.
pub(crate) struct Report {
    sock: BufReader<TcpStream>,
    /// `console` or `other` for stdin, stdout and stderr.
    pub(crate) streams: String,
    pub(crate) ignores_ctrl_c: bool,
    pub(crate) fd3: String,
    /// The file descriptor 3 names.
    pub(crate) fd3_file: String,
    pub(crate) stray: String,
}

/// Makes `cmd` a [`fixture_pseudoconsole_child`], for [`Report::of`] the returned listener. The caller sets the
/// pseudoconsole.
pub(crate) fn prepare(cmd: &mut crate::Command, questions: &Questions) -> TcpListener {
    let (listener, addr) = super::registration_rendezvous();
    cmd.executable(std::env::current_exe().expect("current_exe"))
        .args(fixture_argv(CHILD_TEST));
    crate::test_reexec::scrub_env(|var| _ = cmd.env_remove(var));
    cmd.env(ADDR_ENV, addr).env(ack::ACK_ENV, "1");
    if questions.read_fd3 {
        cmd.env(READ_FD3_ENV, "1");
    }
    if let Some(handle) = questions.stray {
        cmd.env(STRAY_ENV, (handle as isize).to_string());
    }
    listener
}

/// Starts a [`fixture_pseudoconsole_child`] on `console` and reads its report. `configure` is applied last.
pub(crate) fn start(
    console: &Pseudoconsole,
    questions: &Questions,
    configure: impl FnOnce(&mut crate::Command),
) -> (crate::Child, Report) {
    let mut cmd = super::command(Console::Asked);
    let listener = prepare(&mut cmd, questions);
    // SAFETY: the one spawn of `cmd` ends below, while `console` is borrowed.
    unsafe { cmd.pseudoconsole(console.raw()) };
    configure(&mut cmd);
    let child = cmd.spawn().expect("spawn on the pseudoconsole");
    let report = Report::of(&listener, child.id().expect(IDENTITY_READ));
    (child, report)
}

impl Report {
    pub(crate) fn of(listener: &TcpListener, child: crate::identity::ProcessId) -> Report {
        let mut sock = BufReader::new(accept_or_die(listener, child));
        let streams = line(&mut sock);
        let ignores_ctrl_c = line(&mut sock).parse().expect("true or false");
        let (fd3, fd3_file, stray) = (line(&mut sock), line(&mut sock), line(&mut sock));
        Report {
            sock,
            streams,
            ignores_ctrl_c,
            fd3,
            fd3_file,
            stray,
        }
    }

    /// The next thing the child says: [`CTRL_C`], or `read <line>` for the line it read from its stdin.
    pub(crate) fn next(&mut self) -> String {
        line(&mut self.sock)
    }

    /// Lets the child leave, and answers what it said since the last [`next`](Self::next).
    pub(crate) fn release(mut self) -> String {
        self.sock
            .get_ref()
            .shutdown(Shutdown::Write)
            .expect("release the child");
        let mut rest = String::new();
        self.sock.read_to_string(&mut rest).expect("the end of the report");
        rest
    }
}

fn line(sock: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    sock.read_line(&mut line).expect("read the report");
    assert!(line.ends_with('\n'), "the child's report ended early: {line:?}");
    line.trim_end().to_owned()
}
