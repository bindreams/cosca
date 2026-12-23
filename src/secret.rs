//! [`Secret`].

use zeroize::Zeroize;

use crate::error::Error;

/// A password, such as the one [`Auth::Stdin`](crate::elevation::Auth::Stdin) carries.
///
/// The bytes a `Secret` holds are zeroed when it is dropped, and a clone holds and zeroes its own.
/// Its `Debug` is redacted, so it never reaches a log line. [`expose`](Self::expose) is the only
/// readout.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// A password of `bytes`, taken as they are.
    ///
    /// An input that owns a heap buffer it can hand over (a `Vec<u8>`, `String`, `Box<[u8]>` or
    /// `CString`) gives the `Secret` that buffer, which is zeroed with it. A borrowed input or an array
    /// is copied, and the original stays the caller's to wipe.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Secret {
        Secret(bytes.into())
    }

    /// A password held as UTF-16, as a Windows wide string is, kept as UTF-8.
    ///
    /// Every unit is part of the password, a terminating NUL included. The bytes are written into one
    /// buffer of their final size, so no reallocation leaves a copy behind. `units` stays the caller's,
    /// to wipe.
    ///
    /// # Errors
    /// [`Error::Io`] of kind [`InvalidInput`](std::io::ErrorKind::InvalidInput) for an unpaired
    /// surrogate. The error says nothing of the content.
    pub fn from_utf16(units: &[u16]) -> Result<Secret, Error> {
        let chars = || char::decode_utf16(units.iter().copied());
        // The decoder's own error names the surrogate it met, so it is dropped.
        let len = chars()
            .try_fold(0, |len, c| c.map(|c| len + c.len_utf8()))
            .map_err(|_| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "the password is not valid UTF-16",
                ))
            })?;
        let mut bytes = vec![0; len];
        let mut at = 0;
        // Every unit decoded above, so `flatten` drops nothing.
        for c in chars().flatten() {
            at += c.encode_utf8(&mut bytes[at..]).len();
        }
        debug_assert_eq!(at, len);
        Ok(Secret(bytes))
    }

    /// The password's bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
#[path = "secret_tests.rs"]
mod secret_tests;
