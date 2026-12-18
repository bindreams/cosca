//! The `spawn-console-child <how> <new|plain> <argv...>` mode: run this binary again with `<argv...>`
//! through `cosca::Command` (or its async twin), with `new_console()` for `new`, and exit with its code.
//! `<how>` is `sync` or `async`, with `-raw` after it for a spawn that names its `executable()`, which
//! takes the raw `CreateProcessW` backend. The child's stdio is the default, inherited. A `{parent}`
//! argument becomes this process's pid.
//!
//! A test starts this mode on a desktop that no one looks at (`tests/windows_console_identity.rs`), so
//! the console window a `new` child gets is never on the screen: `Command` has no show-state setter.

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

pub fn run(how: &str, console: &str, argv: &[String]) -> ! {
    // A console window of the child would open where a person is looking.
    assert_ne!(
        desktop_name(),
        "Default",
        "spawn-console-child runs on a desktop of its own, never the input desktop"
    );
    let me = std::process::id().to_string();
    let exe = std::env::current_exe().expect("current_exe");
    let argv: Vec<String> = std::iter::once(exe.display().to_string())
        .chain(
            argv.iter()
                .map(|a| if a == "{parent}" { me.clone() } else { a.clone() }),
        )
        .collect();
    let new_console = match console {
        "new" => true,
        "plain" => false,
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
            cmd.status().expect("run the child").code()
        }
        #[cfg(feature = "tokio")]
        "async" => {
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
                cmd.status().await.expect("run the async child").code()
            })
        }
        other => panic!("unknown how {other}"),
    };
    std::process::exit(code.expect("a Windows exit code"))
}
