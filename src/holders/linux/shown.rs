//! What the text of `/proc` shows of an open file: enough to prove that a descriptor is of another file,
//! without a question to the file's own file system, whose server may not answer.

use std::collections::HashMap;

/// What a descriptor's `fdinfo` shows of the file it has open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Shown {
    /// Opened with `O_PATH`: it names the file and has not opened it.
    pub(super) path_only: bool,
    /// The id of the mount it was opened through.
    pub(super) mount: Option<i32>,
    /// The inode number as the kernel has it, from Linux 5.14 on. Comparable with another `ino:` only:
    /// `statx` can show the same inode another number (overlayfs).
    pub(super) ino: Option<u64>,
}

impl Shown {
    /// The kernel prints `flags:` above `mnt_id:`, and `ino:` right after it. The lines below are the file's
    /// driver's own, and may have the same names.
    pub(super) fn parse(fdinfo: &[u8]) -> Shown {
        let text = String::from_utf8_lossy(fdinfo);
        let flags = text
            .lines()
            .take_while(|line| !line.starts_with("mnt_id:"))
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|octal| u32::from_str_radix(octal.trim(), 8).ok());
        // The kernel prints them for every descriptor. Without them the descriptor is asked about.
        debug_assert!(flags.is_some(), "fdinfo shows no flags: {text:?}");
        let mut lines = text.lines().skip_while(|line| !line.starts_with("mnt_id:"));
        Shown {
            path_only: flags.is_some_and(|flags| flags & libc::O_PATH as u32 != 0),
            mount: field(lines.next(), "mnt_id:"),
            ino: field(lines.next(), "ino:"),
        }
    }
}

fn field<T: std::str::FromStr>(line: Option<&str>, name: &str) -> Option<T> {
    line?.strip_prefix(name)?.trim().parse().ok()
}

/// The mounts a thread's `mountinfo` lists: those of its mount namespace, below its root directory.
#[derive(Debug, Default)]
pub(super) struct Mounts(HashMap<i32, (u32, u32)>);

impl Mounts {
    /// A line that does not parse leaves its mount unlisted.
    pub(super) fn parse(mountinfo: &[u8]) -> Mounts {
        let text = String::from_utf8_lossy(mountinfo);
        let mounts = text.lines().filter_map(|line| {
            let mount = mount(line);
            // The kernel prints every line in this format.
            debug_assert!(mount.is_some(), "a mountinfo line does not parse: {line:?}");
            mount
        });
        Mounts(mounts.collect())
    }

    /// The major and minor device number of the mount `id`'s file system, when the mount is listed.
    pub(super) fn device(&self, id: i32) -> Option<(u32, u32)> {
        self.0.get(&id).copied()
    }
}

/// `ID PARENT MAJOR:MINOR ROOT ...`.
fn mount(line: &str) -> Option<(i32, (u32, u32))> {
    let mut fields = line.split(' ');
    let id = fields.next()?.parse().ok()?;
    let (major, minor) = fields.nth(1)?.split_once(':')?;
    Some((id, (major.parse().ok()?, minor.parse().ok()?)))
}

#[cfg(test)]
#[path = "shown_tests.rs"]
mod shown_tests;
