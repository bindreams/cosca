//! What `Child::kill_tree` answers on a real `/proc` mounted with each `hidepid` mode that hides a member, in re-exec'd
//! children (see `test_child::namespaces` for the group's gating).

use std::ffi::CStr;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use crate::containment::cgroup::test_support::pidfd_of;
use crate::error::Error;
use crate::test_child::namespaces as ns;
use crate::test_child::{contain_without_cgroup, contain_without_cgroup_gives, fixture_path};
use crate::test_groups::{namespaces, Group};

/// The members of a tree that `/proc` hides from this process, each with whether the kernel lets this process kill it.
/// `cat` reads the tree's stdin. The files are [`install`]'s.
const MEMBERS: [(&str, &[&str], bool); 3] = [
    ("of another uid that takes the kill", &["/mnt/setuid-cat"], true),
    ("not dumpable", &["/mnt/unreadable-cat"], true),
    (
        "of another uid that refuses the kill",
        &["/mnt/setuid-setpriv", "--reuid", "0", "cat"],
        false,
    ),
];

type Kill = fn(&crate::Child) -> Result<(), Error>;

/// Copies the members' programs to a file system that lets a setuid bit act. A process of a program file its user may
/// not read is not dumpable.
fn install() {
    ns::mount_tmpfs(Path::new("/mnt"));
    for (program, name, mode) in [
        ("/bin/cat", "/mnt/setuid-cat", 0o4755),
        ("/bin/cat", "/mnt/unreadable-cat", 0o711),
        ("/usr/bin/setpriv", "/mnt/setuid-setpriv", 0o4755),
    ] {
        std::fs::copy(program, name).unwrap_or_else(|e| panic!("copy {program} to {name}: {e}"));
        std::fs::set_permissions(name, std::fs::Permissions::from_mode(mode)).expect("set the mode");
    }
}

/// A kill of a process group on a `/proc` mounted with `hidepid`, as `Child::kill_tree` documents it. Under `hidepid=1`
/// a hidden member is listed, so it is killed and waited for, or named as a refuser. Under `hidepid=2` and `hidepid=4`
/// it is not: the group's kill still reaches one that takes it, and one that refuses it is left running under an `Ok`.
///
/// Mutant: a pid whose `stat` is refused is left out of the listing (`Ok` over the refuser under `hidepid=1`).
#[skuld::test]
fn namespaces_a_kill_tree_answers_as_documented_under_each_hidepid(#[fixture(namespaces)] _group: &Group) {
    ns::run_dropping_to_nobody(fixture_path!(fixture_hidepid_1));
    ns::run_dropping_to_nobody(fixture_path!(fixture_hidepid_2));
    ns::run_dropping_to_nobody(fixture_path!(fixture_hidepid_4));
}

#[skuld::test]
fn fixture_hidepid_1() {
    kills_under(c"hidepid=1", true);
}

#[skuld::test]
fn fixture_hidepid_2() {
    kills_under(c"hidepid=2", false);
}

#[skuld::test]
fn fixture_hidepid_4() {
    kills_under(c"hidepid=4", false);
}

/// Kills a tree with each of the [`MEMBERS`] in it, as `nobody`, on a `/proc` mounted with `options`, whose
/// directory shows a hidden pid or does not.
fn kills_under(options: &CStr, listed: bool) {
    if !ns::is_child() {
        return;
    }
    ns::enter_private_mount_ns();
    install();
    ns::mount_proc(Path::new("/proc"), options);
    ns::drop_to_nobody();

    let kills: [(&str, Kill); 2] = [
        ("kill_tree", |child| child.kill_tree()),
        ("kill_tree_timeout", |child| child.kill_tree_timeout(Duration::MAX)),
    ];
    for (what, argv, takes) in MEMBERS {
        for (call, kill) in kills {
            let row = format!("{options:?}, a member {what}, {call}");
            let mut cmd = crate::Command::new();
            // By its path: a directory of `PATH` that `nobody` may not search ends the lookup.
            cmd.args(["/bin/sh", "-c", "exec 3<&0; \"$@\" <&3 & echo $!; wait", "sh"])
                .args(argv);
            contain_without_cgroup(&mut cmd)
                .stdin(crate::Stdio::pipe())
                .and_then(|cmd| cmd.stdout(crate::Stdio::pipe()))
                .expect("pipes");
            let mut child = cmd.spawn().expect("spawn");
            assert_eq!(child.containment(), contain_without_cgroup_gives(), "{row}");
            let mut stdin = child.stdin().expect("a pipe");
            let mut stdout = child.stdout().expect("a pipe");
            let member = started(&mut stdin, &mut stdout);
            let pidfd = pidfd_of(member);
            _ = std::fs::read(format!("/proc/{member}/stat")).expect_err("the member is hidden");
            let shown = std::fs::read_dir("/proc")
                .expect("read /proc")
                .any(|entry| entry.expect("an entry").file_name() == *member.to_string());
            assert_eq!(shown, listed, "{row}");

            let answer = kill(&child);

            let exited = crate::os_process::poll::is_readable(pidfd.as_fd()).expect("poll the member");
            // One sent a `SIGKILL` runs no more, so it does not copy this byte.
            crate::test_child::write_to_possibly_dead_stdin(&mut stdin, b"y");
            drop(stdin);
            let mut copied = Vec::new();
            stdout.read_to_end(&mut copied).expect("read to the member's end");
            assert_eq!(copied, if takes { &b""[..] } else { b"y" }, "{row}: {answer:?}");
            match (listed, takes) {
                (true, true) => assert!(answer.is_ok() && exited, "{row}: {answer:?}, exited: {exited}"),
                (true, false) => assert!(
                    matches!(&answer, Err(error @ Error::Containment { .. })
                        if crate::error::Report(error).to_string().contains(&format!("pid {member}"))),
                    "{row}: {answer:?}"
                ),
                (false, _) => assert!(answer.is_ok(), "{row}: {answer:?}"),
            }
        }
    }
}

/// The pid of the member the root says it started, once the member's own program runs: it copied a byte.
fn started(stdin: &mut crate::PipeWriter, stdout: &mut crate::PipeReader) -> u32 {
    stdin.write_all(b"x").expect("write to the member");
    let mut said = Vec::new();
    // The root's line and the member's byte come in either order.
    while !(said.contains(&b'x') && said.contains(&b'\n')) {
        let mut byte = [0];
        stdout.read_exact(&mut byte).expect("the root and the member start");
        said.push(byte[0]);
    }
    let digits: String = said
        .iter()
        .filter(|byte| byte.is_ascii_digit())
        .map(|&byte| byte as char)
        .collect();
    digits.parse().expect("the root says the member's pid")
}
