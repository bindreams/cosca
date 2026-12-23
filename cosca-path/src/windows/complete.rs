//! Completing a name against a directory as Win32 does, over their spellings. A verbatim directory
//! keeps its `\\?\` here, which [`Path`] does not store: Win32 applies `..` after it past the share,
//! where [`PurePath::join`] and [`PurePath::lexically_normal`] stop at it.

use std::fmt;

use super::{is_separator, Anchor, OsStr, OsString, Path, PathBuf};
use crate::PurePath;

/// A rooted name (`\x`) in a verbatim or device directory. Win32 completes it off that directory's
/// volume: `\t.exe` on `\\?\C:\d`, and on `\\.\C:\d`, is `\\t.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootedOnDevice;

impl fmt::Display for RootedOnDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(r"a rooted name in a verbatim (\\?\) or device (\\.\) directory leaves the directory's volume")
    }
}

impl std::error::Error for RootedOnDevice {}

/// `rest` after the directory spelled `dir`, as units: one `\` goes between them unless `dir` ends in
/// a separator, is empty, or is a bare drive (`C:`, that drive's own current directory). Nothing in
/// `rest` replaces `dir`: `D:\x` after `C:\d` is `C:\d\D:\x`.
pub fn append(dir: &OsStr, rest: &OsStr) -> OsString {
    let mut out = dir.to_owned();
    if rest.as_wtf8().is_empty() {
        return out;
    }
    let bytes = dir.as_wtf8();
    let is_bare_drive = Path::from_os_str(dir)
        .split_drive()
        .is_some_and(|(_, rest)| rest.as_wtf8().is_empty());
    if !bytes.is_empty() && !bytes.last().is_some_and(is_separator) && !is_bare_drive {
        out.0.push(b'\\');
    }
    out.0.extend_from_slice(rest.as_wtf8());
    out
}

/// The string Win32 normalises to complete `name` in the directory spelled `dir`, a fully qualified
/// one: a relative name [`append`]ed to it; a rooted one on its drive or share; any other name as it
/// is, a drive-relative one included, which Win32 completes in that drive's own directory. `.`, `..`
/// and repeated separators stay for `GetFullPathNameW` to apply.
pub fn complete(dir: &OsStr, name: &OsStr) -> Result<OsString, RootedOnDevice> {
    // A verbatim spelling, of either, reads as a device path here, whatever it names.
    let name = Path::from_os_str(name);
    match name.anchor() {
        Anchor::None => Ok(append(dir, name.as_os_str())),
        Anchor::Rooted => {
            let dir = Path::from_os_str(dir);
            if matches!(dir.anchor(), Anchor::Device { .. }) {
                return Err(RootedOnDevice);
            }
            Ok(dir.join(name).into_os_string())
        }
        Anchor::Drive { .. } | Anchor::Unc { .. } | Anchor::Device { .. } => Ok(name.as_os_str().to_owned()),
    }
}

impl Path {
    /// The drive (`C:`) and the text after it, for a path with a drive; `None` for any other.
    pub fn split_drive(&self) -> Option<(&OsStr, &OsStr)> {
        self.drive()?;
        let (drive, rest) = self.bytes().split_at(self.parts().head);
        Some((OsStr::from_wtf8(drive), OsStr::from_wtf8(rest)))
    }

    /// The part of the [file name](PurePath::file_name) after its last `.`, as std's `extension`: a
    /// leading dot starts no extension, and `x.` has an empty one.
    pub fn extension(&self) -> Option<&OsStr> {
        let name = self.file_name()?.as_wtf8();
        let dot = name.iter().rposition(|&b| b == b'.').filter(|&at| at > 0)?;
        Some(OsStr::from_wtf8(&name[dot + 1..]))
    }

    /// The UNC path that a device path in the namespace `UNC` names, in
    /// [normal form](PurePath::lexically_normal): `\\.\UNC\s\h\x` and `//?/unc//s/h/x` are
    /// `\\s\h\x`. The server and the share are empty when missing, as in any UNC path. `None` for any
    /// other path, among them `\\.\UNC` alone and a server `?`, which a plain UNC path cannot spell.
    pub fn device_unc(&self) -> Option<PathBuf> {
        if !matches!(self.anchor(), Anchor::Device { .. }) {
            return None;
        }
        let normal = self.lexically_normal();
        let unc = match normal.bytes().get(4..)? {
            [u, n, c, b'\\', unc @ ..] if [*u, *n, *c].eq_ignore_ascii_case(b"UNC") => unc,
            _ => return None,
        };
        if matches!(unc, [b'?'] | [b'?', b'\\', ..]) {
            return None;
        }
        Some(PathBuf::from_wtf8([br"\\", unc].concat()))
    }
}

#[cfg(test)]
#[path = "complete_tests.rs"]
mod complete_tests;
