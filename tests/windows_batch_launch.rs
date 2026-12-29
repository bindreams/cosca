//! Which names of a batch file `CreateProcessW` starts cmd.exe on: the measurement cosca's `.bat`/`.cmd`
//! gate (`src/child/spawn/batch_gate.rs`) rests on, taken against Windows with no cosca spawn between.
//!
//! `ci.yaml` runs it on Windows 11 (26100) and on Server 2022 (20348). When a row fails, the gate's rule must
//! be derived again from the new behaviour; do not change the row alone.

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
use std::path::Path;

/// Where the script writes that it ran.
#[cfg(windows)]
const MARKER_ENV: &str = "COSCA_BATCH_LAUNCH_MARKER";

/// A directory holding the script under each of `files`, streams included. Created by verbatim path, which
/// keeps a trailing dot or space.
#[cfg(windows)]
fn scripts(files: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_str().expect("a UTF-8 temp directory");
    for file in files {
        std::fs::write(
            format!(r"\\?\{root}\{file}"),
            format!("@echo ran> \"%{MARKER_ENV}%\"\r\n"),
        )
        .unwrap_or_else(|e| panic!("{file:?}: {e}"));
    }
    dir
}

/// What `CreateProcessW` started for `name` as `lpApplicationName`: the file name of the image, or its error.
/// Returns once the process has exited.
#[cfg(windows)]
fn image_started(name: &str, marker: &Path) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle as _;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{
        QueryFullProcessImageNameW, ResumeThread, CREATE_SUSPENDED, PROCESS_NAME_WIN32,
    };

    let child = common::spawn_locked_raw_with(
        name,
        &[] as &[&str],
        &[(MARKER_ENV, marker.to_str().expect("a UTF-8 temp directory"))],
        // Suspended until its image is read: an exited process does not name its image.
        CREATE_SUSPENDED.0,
        common::Console::Hidden,
        common::RawOptions {
            exact_image: true,
            stdio: common::RawStdio::Null,
            ..Default::default()
        },
    )?;
    let mut buffer = vec![0u16; 32_768];
    let mut len = buffer.len() as u32;
    // SAFETY: `child` owns the live process handle, and `len` is `buffer`'s length in units.
    unsafe {
        QueryFullProcessImageNameW(
            HANDLE(child.process().as_raw_handle()),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .expect("the image of the suspended child");
    // SAFETY: `child` owns the live handle of the suspended initial thread.
    let suspends = unsafe { ResumeThread(HANDLE(child.thread().as_raw_handle())) };
    assert_eq!(suspends, 1, "{name:?}: the child starts with one suspend");
    child.wait().expect("wait for the child");
    let image = String::from_utf16_lossy(&buffer[..len as usize]);
    Ok(image.rsplit('\\').next().unwrap_or_default().to_ascii_lowercase())
}

/// Every name is given plain and by `\\.\`, which Win32 trims alike, and by `\\?\`, which it leaves as written.
/// Not here: an 8.3 name, which a volume may not have, and a share, which a test cannot have without
/// configuring one.
#[cfg(windows)]
#[skuld::test]
fn create_process_starts_cmd_exactly_on_the_measured_names() {
    use windows::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS};
    // A file that is no program must not raise an error box. The process is this test's own under nextest.
    // SAFETY: plain process-state call.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };

    const CMD: bool = true;
    const NOTHING: bool = false;
    let main = scripts(&[
        "x.bat",
        "x.cmd",
        ".bat",
        "x.exe.bat",
        "x.bat.exe",
        "x.batch",
        "bat",
        "z.txt",
        "y.exe",
        "y.exe:payload.bat",
        "x.bat:s",
        "x.bat:s.cmd",
        "x.bat:y.exe",
    ]);
    // A file whose own name ends in the dot or the space, alone and beside `x.bat`.
    let dot = scripts(&["x.bat."]);
    let space = scripts(&["x.bat "]);
    let dot_beside = scripts(&["x.bat", "x.bat."]);
    let space_beside = scripts(&["x.bat", "x.bat "]);

    // (directory, name, plain and `\\.\`, `\\?\`)
    let rows = [
        (&main, "x.bat", CMD, CMD),
        (&main, "X.BAT", CMD, CMD),
        (&main, "x.cmd", CMD, CMD),
        (&main, ".bat", CMD, CMD),
        (&main, "x.exe.bat", CMD, CMD),
        (&main, "x.bat.", CMD, NOTHING),
        // One trailing space.
        (&main, "x.bat ", CMD, NOTHING),
        (&main, "x.bat. .", CMD, NOTHING),
        (&main, "x.cmd. .", CMD, NOTHING),
        (&main, "y.exe:payload.bat", CMD, CMD),
        (&main, "y.exe:payload.bat.", CMD, NOTHING),
        (&main, "x.bat:s.cmd", CMD, CMD),
        // The gate never sees these two: they are refused as names of no file.
        (&main, r"x.bat\.", CMD, NOTHING),
        (&main, r"x.bat\y\..", CMD, NOTHING),
        (&main, "x.bat:s", NOTHING, NOTHING),
        (&main, "x.bat:", NOTHING, NOTHING),
        (&main, "x.bat::$DATA", NOTHING, NOTHING),
        (&main, "x.bat:s:$DATA", NOTHING, NOTHING),
        (&main, "x.bat:y.exe", NOTHING, NOTHING),
        (&main, "y.exe:payload.bat:$DATA", NOTHING, NOTHING),
        (&main, r"x.bat\", NOTHING, NOTHING),
        (&main, r"x.bat\...", NOTHING, NOTHING),
        // One trailing space each.
        (&main, r"x.bat\ ", NOTHING, NOTHING),
        (&main, r"x.bat\. ", NOTHING, NOTHING),
        (&main, "x.bat.exe", NOTHING, NOTHING),
        (&main, "x.batch", NOTHING, NOTHING),
        (&main, "bat", NOTHING, NOTHING),
        (&main, "z.txt", NOTHING, NOTHING),
        (&main, "y.exe", NOTHING, NOTHING),
        (&dot, "x.bat.", NOTHING, NOTHING),
        (&space, "x.bat ", NOTHING, NOTHING),
        (&dot_beside, "x.bat.", CMD, NOTHING),
        (&space_beside, "x.bat ", CMD, NOTHING),
    ];

    let markers = tempfile::tempdir().expect("tempdir");
    let mut wrong = Vec::new();
    for (row, (dir, name, trimmed, verbatim)) in rows.into_iter().enumerate() {
        let root = dir.path().to_str().expect("a UTF-8 temp directory");
        for (column, (prefix, starts_cmd)) in [("", trimmed), (r"\\.\", trimmed), (r"\\?\", verbatim)]
            .into_iter()
            .enumerate()
        {
            let marker = markers.path().join(format!("{row}-{column}"));
            let started = image_started(&format!(r"{prefix}{root}\{name}"), &marker);
            let ran = marker.exists();
            let line = format!("{prefix:4} {name:?}: started {started:?}, script ran: {ran}");
            println!("{line}");
            let as_measured = match &started {
                Ok(image) => starts_cmd && image == "cmd.exe",
                Err(_) => !starts_cmd && !ran,
            };
            if !as_measured {
                wrong.push(format!("{line}, measured to start cmd.exe: {starts_cmd}"));
            }
            if prefix.is_empty() && ["x.bat", "x.cmd"].contains(&name) {
                assert!(ran, "the script cmd.exe was started on must leave its marker: {line}");
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    test_harness::run_suite()
}
