//! The `spawn-console-child <how> <new|new-group|plain> <streams> <argv...>` mode: run this binary again with
//! `<argv...>` through `cosca::Command` (or its async twin), with `new_console()` for `new`, with
//! `new_console()` and `new_process_group(true)` for `new-group`, and exit with its code.
//! `<how>` is `sync` or `async`, with `-raw` after it for a spawn that names its `executable()`, which
//! takes the raw `CreateProcessW` backend. `<streams>` is what the child's standard streams are:
//! `inherit`, `piped` and `given` leave all three at the default, inherited; `mixed` makes stdout a pipe;
//! `merged` makes stdin a pipe and merges stderr onto stdout. Only `sync` takes `mixed` and `merged`. A
//! `{parent}` argument becomes this process's pid.
//!
//! Every word but `piped` and `given` has the helper's own three standard handles be handles it opened by
//! name on its console (`CONIN$` once, `CONOUT$` twice, read and write), which is what Git Bash hands the
//! programs it starts: Windows kills such a handle in a child with a console of its own, so the child's
//! inherited streams are only usable if they are replaced there. `given` keeps the handles the helper's
//! console gave it, as a program started from `cmd` has them. A test starts the helper on the null device
//! with a console of its own. `piped` is for a test that gives the helper a pipe for stdout, to read what the
//! child writes there.
//!
//! The child is started with `spawn()` and `wait()`: `status()` would set stdout and stderr to inherit and
//! undo `mixed` and `merged`.

/// The name of the desktop this thread runs on. A person looks at the one named `Default`.
fn desktop_name() -> String {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::StationsAndDesktops::{GetThreadDesktop, GetUserObjectInformationW, UOI_NAME};
    use windows::Win32::System::Threading::GetCurrentThreadId;

    // SAFETY: the calling thread's own desktop handle, which is not closed; `buf` is a live buffer of the
    // size passed.
    unsafe {
        let desktop = GetThreadDesktop(GetCurrentThreadId()).expect("this thread's desktop");
        let mut buf = [0u16; 256];
        GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            None,
        )
        .expect("read the desktop's name");
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }
}

/// Whether `stream` of this process is a handle of its own console.
fn std_is_console(stream: windows::Win32::System::Console::STD_HANDLE) -> bool {
    use windows::Win32::System::Console::{GetConsoleMode, GetStdHandle, CONSOLE_MODE};

    let mut mode = CONSOLE_MODE(0);
    // SAFETY: `GetStdHandle` takes a plain argument; `mode` is a live out-parameter.
    unsafe { GetStdHandle(stream).is_ok_and(|h| GetConsoleMode(h, &mut mode).is_ok()) }
}

/// Makes this process's standard handles `CONIN$`, `CONOUT$` and `CONOUT$`, opened here and left open, in
/// place of the ones Windows gave it.
fn open_console_std_handles() {
    use std::fs::OpenOptions;
    use std::os::windows::io::IntoRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

    for (stream, name) in [
        (STD_INPUT_HANDLE, "CONIN$"),
        (STD_OUTPUT_HANDLE, "CONOUT$"),
        (STD_ERROR_HANDLE, "CONOUT$"),
    ] {
        let handle = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .unwrap_or_else(|e| panic!("open {name}: {e}"))
            .into_raw_handle();
        // SAFETY: `handle` is open and stays open, owned by nothing; `SetStdHandle` takes a plain argument.
        unsafe { SetStdHandle(stream, HANDLE(handle)) }.unwrap_or_else(|e| panic!("set the handle of {name}: {e}"));
    }
}

pub fn run(how: &str, console: &str, streams: &str, argv: &[String]) -> ! {
    // A console window of the child would open where a person is looking.
    assert_ne!(
        desktop_name(),
        "Default",
        "spawn-console-child runs on a desktop of its own, never the input desktop"
    );
    if streams != "piped" {
        use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
        if streams != "given" {
            open_console_std_handles();
        }
        assert!(
            [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
                .into_iter()
                .all(std_is_console),
            "spawn-console-child needs its three standard handles to be its console's: start it with a \
             console of its own"
        );
    }
    let me = std::process::id().to_string();
    let exe = std::env::current_exe().expect("current_exe");
    let argv: Vec<String> = std::iter::once(exe.display().to_string())
        .chain(
            argv.iter()
                .map(|a| if a == "{parent}" { me.clone() } else { a.clone() }),
        )
        .collect();
    let (new_console, new_group) = match console {
        "new" => (true, false),
        "new-group" => (true, true),
        "plain" => (false, false),
        other => panic!("unknown console {other}"),
    };
    let (api, raw) = match how.strip_suffix("-raw") {
        Some(api) => (api, true),
        None => (how, false),
    };
    let code = match api {
        "sync" => {
            let mut cmd = cosca::Command::new();
            cmd.args(&argv);
            if raw {
                cmd.executable(&exe);
            }
            if new_console {
                cmd.new_console();
            }
            if new_group {
                cmd.new_process_group(true);
            }
            match streams {
                "inherit" | "piped" | "given" => {}
                "mixed" => {
                    cmd.stdout(cosca::Stdio::pipe_out()).expect("stdout is a pipe");
                }
                "merged" => {
                    cmd.stdin(cosca::Stdio::pipe_in()).expect("stdin is a pipe");
                    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT))
                        .expect("stderr is merged onto stdout");
                }
                other => panic!("unknown streams {other}"),
            }
            let child = cmd.spawn().expect("start the child");
            child.wait().expect("wait for the child").code()
        }
        #[cfg(feature = "tokio")]
        "async" => {
            assert!(
                matches!(streams, "inherit" | "piped" | "given"),
                "the async helper takes inherit, piped or given streams, not {streams}"
            );
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build the helper's runtime");
            rt.block_on(async {
                let mut cmd = cosca::tokio::Command::new();
                cmd.args(&argv);
                if raw {
                    cmd.executable(&exe);
                }
                if new_console {
                    cmd.new_console();
                }
                if new_group {
                    cmd.new_process_group(true);
                }
                cmd.status().await.expect("run the async child").code()
            })
        }
        other => panic!("unknown how {other}"),
    };
    std::process::exit(code.expect("a Windows exit code"))
}
