//! The `nested-chain*` modes: a contained root starts a nested middle, which starts a member of its own.
//! `tests/lifecycle.rs` reads what containment the member got, and kills the root's tree.

use std::io::Write as _;

use cosca::containment::Nesting;

use crate::mode_command::mode_command;

/// The root: starts the middle contained, and with `how` `mark-cleared`, from a cleared environment, or
/// `opaque`, with [`Nesting::Opaque`]. Then waits for it, so a chain that breaks ends this process too.
pub fn root(report: &str, member: &str, how: &str) {
    let mut cmd = mode_command("nested-chain-middle", &[report, member, how]);
    cmd.contain();
    match how {
        "mark-cleared" => {
            cmd.env_clear().env(crate::ack::ACK_ENV, "1");
            // Winsock does not start without it.
            #[cfg(windows)]
            cmd.env("SystemRoot", std::env::var_os("SystemRoot").expect("SystemRoot"));
        }
        "opaque" => _ = cmd.nesting(Nesting::Opaque),
        other => panic!("unknown chain {other:?}"),
    }
    let middle = cmd.spawn().expect("spawn the middle");
    middle.wait().expect("reap the middle");
}

/// The middle: starts the member contained, sends its containment to `report` as one line, and waits for it.
///
/// Under `opaque` the member asks for a tree walk, which is one mechanism on every host of a platform.
pub fn middle(report: &str, member: &str, how: &str) {
    let mut cmd = mode_command("control-echo-pid", &[member, "C"]);
    match how {
        "mark-cleared" => cmd.contain(),
        "opaque" => cmd.contain_with(cosca::ContainMode::TreeWalk),
        other => panic!("unknown chain {other:?}"),
    };
    let child = cmd.spawn().expect("spawn the member");
    let mut sock = crate::ack::connect_control(report).expect("connect to the test");
    writeln!(sock, "{:?}", child.containment()).expect("report");
    child.wait().expect("reap the member");
}
