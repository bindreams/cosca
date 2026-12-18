//! The file question against real files, and the reading of its answer.

use std::fs::File;
use std::os::windows::io::AsHandle as _;

use super::{of, of_from, pids};

/// Mutant: return an empty list.
#[skuld::test]
fn a_file_this_process_has_open_lists_this_process() {
    let held = tempfile::NamedTempFile::new().expect("a temporary file");
    let asked = File::open(held.path()).expect("a second handle");

    let users = of(asked.as_handle()).expect("the file's users");

    assert!(users.contains(&std::process::id()), "{users:?}");
}

/// The status the real call gives a buffer too short for the list is one `read_whole` grows on. A 16-byte
/// buffer holds one pid, and every process maps `ntdll.dll`.
///
/// Mutant: the pids that fitted the first buffer are the answer.
#[skuld::test]
fn the_real_call_grows_a_short_first_buffer() {
    let system = std::env::var_os("SystemRoot").expect("SystemRoot");
    let ntdll = File::open(std::path::Path::new(&system).join(r"System32\ntdll.dll")).expect("open ntdll.dll");

    let users = of_from(ntdll.as_handle(), 16).expect("the file's users, over a buffer that holds one");

    assert!(users.len() > 1, "{users:?}");
    assert!(users.contains(&std::process::id()), "{users:?}");
}

/// The bytes of a list that states `count` and holds `listed`.
fn list(count: u32, listed: &[usize]) -> Vec<u8> {
    let mut bytes = (count as usize).to_ne_bytes().to_vec();
    for pid in listed {
        bytes.extend(pid.to_ne_bytes());
    }
    bytes
}

/// The count says how many pids are in the list, whatever follows them.
///
/// Mutants: every pid in the buffer is listed; the first is left out.
#[skuld::test]
fn as_many_pids_are_read_as_the_list_counts() {
    assert_eq!(pids(&list(2, &[8, 12, 16])).expect("a well-formed list"), [8, 12]);
    assert_eq!(pids(&list(0, &[])).expect("an empty list"), [] as [u32; 0]);
}

/// A list that does not lie whole in the answer fails, never shortens: a short list would leave out a user.
///
/// Mutant: the pids that are there are the answer.
#[skuld::test]
fn a_list_past_the_end_is_an_error() {
    pids(&list(3, &[8, 12])).expect_err("the third pid is not in the list");
    pids(&list(u32::MAX, &[8])).expect_err("the list is far shorter than it counts");
    pids(&[0, 0]).expect_err("the count is not in the list");
}

/// A pid cut to 32 bits would name another process.
///
/// Mutant: the pid is cut to a `u32`.
#[cfg(target_pointer_width = "64")]
#[skuld::test]
fn a_pid_wider_than_a_dword_is_an_error() {
    pids(&list(1, &[u32::MAX as usize + 9])).expect_err("the pid is too wide");
}
