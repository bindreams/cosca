use super::{Mounts, Shown};

/// Mutant: take any `ino:` line.
#[skuld::test]
fn fdinfo_gives_the_mount_and_the_inode() {
    for (text, mount, ino) in [
        // Linux 5.6.
        ("pos:\t0\nflags:\t0100000\nmnt_id:\t29\n", Some(29), None),
        // Linux 5.14.
        (
            "pos:\t0\nflags:\t0100000\nmnt_id:\t29\nino:\t524846\n",
            Some(29),
            Some(524_846),
        ),
        // A driver's own line.
        (
            "pos:\t0\nflags:\t0100000\nmnt_id:\t29\nstate:\tidle\nino:\t7\n",
            Some(29),
            None,
        ),
        // No mount id.
        ("flags:\t0100000\n", None, None),
    ] {
        assert_eq!(Shown::parse(text.as_bytes()), Shown { mount, ino }, "{text:?}");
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
