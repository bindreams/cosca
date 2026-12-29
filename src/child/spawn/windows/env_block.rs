//! The environment block `CreateProcessW` takes.

use std::os::windows::ffi::OsStrExt;

use crate::lookup::env::debug_assert_no_nul_wide;
use crate::Env;

/// Every entry of `env` in its order, as `NAME=value\0`, closed by a NUL. An empty environment is a double
/// NUL, since a block ends in two.
///
/// It is not sorted: a child reads every variable of an unsorted block, and the first entry of a name
/// (measured on Windows 10.0.26100). No name or value holds a NUL (see
/// [`ensure_child_pair`](crate::lookup::env::ensure_child_pair)).
pub(super) fn block_of(env: &Env) -> Vec<u16> {
    let mut block: Vec<u16> = Vec::new();
    for (name, value) in env.raw() {
        debug_assert_no_nul_wide("environment key", name);
        debug_assert_no_nul_wide("environment value", value);
        block.extend(name.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
#[path = "env_block_tests.rs"]
mod env_block_tests;
