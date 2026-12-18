//! Windows: the kernel is asked about the file and its streams, between two reads of the process list.

use std::collections::HashMap;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use super::{proved, Holder};
use crate::error::{win32_io_error, Error, Report};
use crate::identity::windows_file_streams::{alternate_streams, open_stream};
use crate::identity::{windows_image_path, Kernel, ProcessId, RawPid};
use crate::os_process::windows::open_verified;

/// The users of one file, and the process lists read before and after they were asked for.
pub(super) struct Question<'k> {
    kernel: &'k dyn Kernel,
    before: HashMap<RawPid, ProcessId>,
    users: Vec<RawPid>,
    after: HashMap<RawPid, ProcessId>,
}

impl<'k> Question<'k> {
    pub(super) fn ask(kernel: &'k dyn Kernel, path: &Path) -> Result<Self, Error> {
        let file = open(path).map_err(Error::Io)?;
        let before = identities(kernel)?;
        let users = users(kernel, file.as_handle()).map_err(Error::Io)?;
        let after = identities(kernel)?;
        Ok(Self {
            kernel,
            before,
            users,
            after,
        })
    }

    pub(super) fn candidates(&self) -> Vec<RawPid> {
        self.users.clone()
    }

    pub(super) fn look(&self, pid: RawPid) -> Holder {
        let id = proved(self.before.get(&pid).copied(), self.after.get(&pid).copied());
        Holder {
            pid,
            id,
            image: id.and_then(|id| image(self.kernel, id)),
        }
    }
}

/// `path`, opened to ask about it: reading attributes conflicts with no holder's share mode, and
/// `FILE_FLAG_BACKUP_SEMANTICS` lets a directory open.
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

/// The pids of the processes that use `file` or one of its alternate streams. A stream's users are not among
/// the file's, and are in the way of deleting or renaming it all the same.
fn users(kernel: &dyn Kernel, file: BorrowedHandle<'_>) -> std::io::Result<Vec<RawPid>> {
    let mut users = kernel.file_users(file)?;
    for name in alternate_streams(file)? {
        if let Some(stream) = open_stream(file, &name)? {
            users.extend(kernel.file_users(stream.as_handle())?);
        }
    }
    Ok(users)
}

/// The identity of every process listed now, by pid.
fn identities(kernel: &dyn Kernel) -> Result<HashMap<RawPid, ProcessId>, Error> {
    let rows = kernel.processes().map_err(Error::Io)?;
    Ok(rows.into_iter().map(|row| (row.id.pid(), row.id)).collect())
}

/// The program the process `id` runs. `None`: it has exited, or the OS would not let cosca read it.
fn image(kernel: &dyn Kernel, id: ProcessId) -> Option<PathBuf> {
    let read = match open_verified(kernel, id) {
        Ok(Some((process, _))) => windows_image_path(process.as_handle()).map_err(|e| Error::Io(win32_io_error(e))),
        Ok(None) => {
            log::debug!("holders: pid {} exited before its program was read", id.pid());
            return None;
        }
        Err(e) => Err(e),
    };
    read.inspect_err(|e| {
        log::debug!(
            "holders: the program of pid {} could not be read ({report})",
            id.pid(),
            report = Report(e)
        );
    })
    .ok()
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
