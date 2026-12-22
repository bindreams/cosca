//! The fork of each Unix, as its callers see it: what it returns ([`Fork`]), and the one signature
//! ([`ForkFn`]) the spawn core takes. The platform says what a parent holds of the new child ([`NewChild`])
//! and how a child can be made ([`CloneKind`]).

#[cfg(target_os = "linux")]
pub(crate) use super::linux::fork::{CloneKind, NewChild};
#[cfg(target_os = "macos")]
pub(crate) use super::macos::fork::{CloneKind, NewChild};

/// Which side of the fork a caller is on.
#[derive(Debug)]
pub(crate) enum Fork {
    /// In the child.
    Child,
    /// In the parent.
    Parent(NewChild),
}

/// The fork a caller is given: the platform's, or a stand-in that answers as the kernel would not. The
/// contract is the platform's fork's.
pub(crate) type ForkFn = unsafe fn(CloneKind) -> Result<Fork, i32>;

/// A fork the kernel refused with `errno`: no child was made. The stand-in a test or an injected fault
/// puts in a [`ForkFn`]'s place, as `|_| fails_with(libc::EAGAIN)`. Linux's shim injects one; on macOS only
/// a test does.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn fails_with(errno: i32) -> Result<Fork, i32> {
    Err(errno)
}
