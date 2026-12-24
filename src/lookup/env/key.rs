//! Environment-variable key identity, compared the way Windows and std's own `EnvKey` compare it.

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN};

/// A variable's name, ordered by `CompareStringOrdinal(.., bIgnoreCase = TRUE)`, as std orders its
/// `EnvKey`: each UTF-16 code unit is uppercased to exactly one code unit by Windows' own table,
/// then compared by value. So `ß` never equals `SS`, surrogates (paired or not) match only
/// themselves, and the order is the case-insensitive ordinal sort `CreateProcessW` expects of an
/// environment block. The table is the OS's, so it is asked rather than modelled.
///
/// It borrows the name, and a comparison allocates nothing.
///
/// This equals std for names under 2^31 UTF-16 units. std passes longer lengths to
/// `CompareStringOrdinal` with `as _`, which truncates them; this compares every name in pieces and
/// stays correct, deliberately.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EnvKey<'a>(&'a OsStr);

impl<'a> EnvKey<'a> {
    pub(crate) fn new(name: &'a OsStr) -> Self {
        Self(name)
    }
}

impl Ord for EnvKey<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_ignore_case::<PIECE>(self.0.encode_wide(), other.0.encode_wide())
    }
}

impl PartialOrd for EnvKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for EnvKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for EnvKey<'_> {}

/// The units of a name compared at a time, held on the stack.
const PIECE: usize = 64;

/// Compare `a` and `b` in `N`-unit pieces. The fold is per code unit, so comparing piecewise and
/// then by length is exactly the whole-string comparison.
fn cmp_ignore_case<const N: usize>(mut a: impl Iterator<Item = u16>, mut b: impl Iterator<Item = u16>) -> Ordering {
    const {
        assert!(
            N >= 1 && N <= i32::MAX as usize,
            "a piece must fit CompareStringOrdinal's lengths"
        )
    };
    let (mut left, mut right) = ([0; N], [0; N]);
    loop {
        let (in_left, in_right) = (fill(&mut left, &mut a), fill(&mut right, &mut b));
        let common = in_left.min(in_right);
        if common > 0 {
            // SAFETY: both slices are valid for their lengths, which `N` keeps within `i32`.
            let result = unsafe { CompareStringOrdinal(&left[..common], &right[..common], true) };
            match result {
                CSTR_EQUAL => {}
                CSTR_LESS_THAN => return Ordering::Less,
                CSTR_GREATER_THAN => return Ordering::Greater,
                // Fails only on invalid parameters, which the slices rule out.
                _ => panic!("comparing environment keys failed: {}", std::io::Error::last_os_error()),
            }
        }
        // A piece that is not full is its name's last.
        if in_left != in_right || in_left < N {
            return in_left.cmp(&in_right);
        }
    }
}

/// Fill `piece` from the front with what `units` still holds, and count it.
fn fill(piece: &mut [u16], units: &mut impl Iterator<Item = u16>) -> usize {
    piece.iter_mut().zip(units).map(|(slot, unit)| *slot = unit).count()
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod key_tests;
