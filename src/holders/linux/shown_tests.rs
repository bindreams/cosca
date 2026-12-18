use super::{Mounts, Shown};

/// Mutants: read the flags as decimal; unreadable flags mean `O_PATH`; take any `flags:` line; take any `ino:`
/// line.
#[skuld::test]
fn fdinfo_gives_the_flag_the_mount_and_the_inode() {
    let o_path = format!("flags:\t0{:o}\n", libc::O_PATH);
    let o_path_closing = format!("flags:\t0{:o}\n", libc::O_PATH | libc::O_CLOEXEC);
    for (text, path_only, mount, ino) in [
        // Linux 5.6.
        (
            "pos:\t0\nflags:\t0100000\nmnt_id:\t29\n".to_owned(),
            false,
            Some(29),
            None,
        ),
        // Linux 5.14.
        (
            "pos:\t0\nflags:\t0100000\nmnt_id:\t29\nino:\t524846\n".to_owned(),
            false,
            Some(29),
            Some(524_846),
        ),
        // A driver's own line.
        (
            "pos:\t0\nflags:\t0100000\nmnt_id:\t29\nstate:\tidle\nino:\t7\n".to_owned(),
            false,
            Some(29),
            None,
        ),
        // No mount id.
        ("flags:\t0100000\n".to_owned(), false, None, None),
        // Opened with `O_PATH`.
        (
            format!("pos:\t0\n{o_path}mnt_id:\t29\nino:\t7\n"),
            true,
            Some(29),
            Some(7),
        ),
        (
            format!("pos:\t0\n{o_path_closing}mnt_id:\t29\nino:\t7\n"),
            true,
            Some(29),
            Some(7),
        ),
        // No flags, flags that do not parse, and a driver's own `flags:` line below the mount id.
        ("pos:\t0\nmnt_id:\t29\n".to_owned(), false, Some(29), None),
        ("pos:\t0\nflags:\tx\nmnt_id:\t29\n".to_owned(), false, Some(29), None),
        (format!("pos:\t0\nmnt_id:\t29\n{o_path}"), false, Some(29), None),
    ] {
        let expected = Shown { path_only, mount, ino };
        assert_eq!(Shown::parse(text.as_bytes()), expected, "{text:?}");
    }
}

/// Mutant: take the parent's id.
#[skuld::test]
fn mountinfo_gives_each_mounts_device() {
    let mounts = Mounts::parse(
        b"36 35 98:0 / / rw,noatime - ext4 /dev/root rw\n\
          41 36 0:50 /sub /mnt/a\\040b rw shared:1 master:2 - nfs4 host:/srv rw\n\
          42 36 broken / /mnt/c rw - tmpfs tmpfs rw\n",
    );

    assert_eq!(mounts.device(36), Some((98, 0)));
    assert_eq!(mounts.device(41), Some((0, 50)));
    assert_eq!(mounts.device(42), None, "its line does not parse");
    assert_eq!(mounts.device(35), None, "named only as a parent");
}
