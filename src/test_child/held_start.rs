//! `cosca_testbin_held_start` as a child: it stays inside its start-up, in its own TLS callback, until its stdin
//! closes, then prints a line and parks.

use std::io::{BufRead as _, Read as _};

/// A command that runs `image`, a build of `cosca_testbin_held_start`. It has no console setting: the test chooses
/// one that opens no window.
pub(crate) fn command(image: std::path::PathBuf) -> crate::Command {
    let mut cmd = super::command(super::Console::Asked);
    // `args` is the whole argv, program name included.
    cmd.executable(image).args(["cosca_testbin_held_start"]);
    cmd.contain();
    cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(crate::Stdio::null()).expect("stderr null");
    cmd
}

/// Reads the byte the child writes inside its start-up.
pub(crate) fn await_held(stdout: &mut crate::PipeReader) {
    let mut byte = [0u8; 1];
    stdout
        .read_exact(&mut byte)
        .expect("the byte the child writes inside its start-up");
    assert_eq!(&byte, b"T");
}

/// Reads the first line of the child's `main`, which shows its start-up over, once its stdin is closed.
pub(crate) fn await_started(stdout: crate::PipeReader) {
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .expect("the first line of the child's main");
    assert_eq!(line.trim_end(), "started");
}

/// The x64 build of the image, for the tests of the `X64_EMULATION` group, whose precondition checked it.
#[cfg(target_arch = "aarch64")]
pub(crate) fn x64_image() -> std::path::PathBuf {
    std::env::var_os(crate::test_groups::X64_HELD_START)
        .expect("the group's precondition checked the variable")
        .into()
}
