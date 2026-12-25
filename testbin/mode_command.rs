//! The builder of the commands a mode starts other modes of this binary with.

/// A windowless command running `mode extra...` of this binary.
pub fn mode_command(mode: &str, extra: &[&str]) -> cosca::Command {
    let exe = std::env::current_exe().expect("own path");
    let exe = exe.to_str().expect("UTF-8 path").to_owned();
    let mut cmd = cosca::Command::new();
    cmd.args([exe.as_str(), mode]);
    cmd.args(extra);
    cmd.env(crate::ack::ACK_ENV, "1");
    cmd.stdout(cosca::Stdio::null()).expect("null stdout");
    cmd.stderr(cosca::Stdio::null()).expect("null stderr");
    cmd.no_window();
    cmd
}
