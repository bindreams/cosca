//! The child end of a slot that inherits this process's std stream, on Unix.

use std::os::fd::AsFd;

use super::ChildEnd;

/// A dup of `stream`'s descriptor.
pub(super) fn inherit(stream: impl AsFd) -> std::io::Result<ChildEnd> {
    stream.as_fd().try_clone_to_owned()
}
