//! Test fixtures shared by the shim's tests.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::protocol::{ShimArgs, ShimIdentity, IDENTITY_PRESENT};

/// A temp directory for a private directory or shim link: mode 0700 whatever the umask, because the path check
/// refuses a non-sticky directory others can write. Its ancestors are the environment's: a group-writable,
/// non-sticky `TMPDIR` is still refused.
pub(crate) fn private_tmp() -> tempfile::TempDir {
    let owner_only = std::fs::Permissions::from_mode(0o700);
    // Made 0700 by its `mkdir`, so nobody else can write it at any moment; the umask can only clear owner bits,
    // which the chmod puts back.
    let tmp = tempfile::Builder::new()
        .permissions(owner_only.clone())
        .tempdir()
        .expect("a temp directory");
    std::fs::set_permissions(tmp.path(), owner_only).expect("chmod the temp directory");
    tmp
}

/// A `ShimArgs` for `program` and `rest`, whose identity follows the platform.
pub(crate) fn shim_args(program: &[u8], rest: &[&[u8]]) -> ShimArgs {
    ShimArgs {
        dir: PathBuf::from("/tmp/cosca-x1"),
        cosca_pid: 4242,
        cosca_identity: IDENTITY_PRESENT.then_some(ShimIdentity {
            unique_id: 7,
            id_version: 9,
        }),
        cosca_euid: 1000,
        search_path: None,
        lookup_policy: crate::lookup::ErrorPolicy::STOP,
        program: OsString::from_vec(program.to_vec()),
        args: rest.iter().map(|a| OsString::from_vec(a.to_vec())).collect(),
    }
}
