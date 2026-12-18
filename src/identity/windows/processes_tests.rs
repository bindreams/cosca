//! The process list against real processes: the only check that the fields the `windows` crate leaves
//! unnamed are where this module reads them. Its row order is pinned in `containment::enumerate`.

use std::mem::{offset_of, size_of};

use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

use super::{list, list_from, records, ListedProcess};
use crate::identity::ProcessId;
use crate::test_child::live_blocker;

fn row_of(rows: &[ListedProcess], pid: u32) -> &ListedProcess {
    rows.iter()
        .find(|row| row.id.pid() == pid)
        .unwrap_or_else(|| panic!("pid {pid} is not listed"))
}

/// The identity of a row is the one `ProcessId::of` reads (`GetProcessTimes`), for this process and for a
/// live child.
///
/// Mutant: the time is read from `Reserved1[16..24]`.
#[skuld::test]
fn the_lists_creation_time_is_the_one_getprocesstimes_gives() {
    let (_child, _stdin, child) = live_blocker();

    let rows = list().expect("the process list");

    for id in [ProcessId::current(), child] {
        assert_eq!(row_of(&rows, id.pid()).id, id);
    }
}

/// A live child's row names this process as its creator.
///
/// Mutant: the creator is read from another reserved pointer (`Reserved3`).
#[skuld::test]
fn a_childs_row_names_this_process_as_its_creator() {
    let (_child, _stdin, child) = live_blocker();

    let rows = list().expect("the process list");

    assert_eq!(row_of(&rows, child.pid()).creator, std::process::id());
}

/// The bytes of one record of pid `pid`, created by `creator`; `next` is its `NextEntryOffset`.
fn record(pid: usize, creator: usize, next: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; size_of::<SYSTEM_PROCESS_INFORMATION>()];
    let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
    put(
        offset_of!(SYSTEM_PROCESS_INFORMATION, NextEntryOffset),
        &next.to_ne_bytes(),
    );
    put(
        offset_of!(SYSTEM_PROCESS_INFORMATION, UniqueProcessId),
        &pid.to_ne_bytes(),
    );
    put(
        offset_of!(SYSTEM_PROCESS_INFORMATION, Reserved2),
        &creator.to_ne_bytes(),
    );
    bytes
}

/// The bytes of two records, of pids 8 and 12, both created by 4, with 8 bytes between them (a thread's
/// record, say). `next` is the first's `NextEntryOffset`.
fn two_records(next: u32) -> Vec<u8> {
    let mut bytes = record(8, 4, next);
    bytes.extend([0u8; 8]);
    bytes.extend(record(12, 4, 0));
    bytes
}

/// The records are followed by their offsets, in order, to the one whose offset is 0.
///
/// Mutants: the next record is taken to start at the end of the fixed part; the walk stops after the first.
#[skuld::test]
fn the_records_are_followed_by_their_offsets() {
    let size = size_of::<SYSTEM_PROCESS_INFORMATION>() as u32;

    let rows = records(&two_records(size + 8)).expect("a well-formed list");

    let pids: Vec<_> = rows.iter().map(|row| (row.id.pid(), row.creator)).collect();
    assert_eq!(pids, [(8, 4), (12, 4)]);
}

/// A record that does not lie whole in the list fails the list, never shortens it: a short list would read
/// as "no descendants".
///
/// Mutant: a record past the end ends the walk with the rows so far.
#[skuld::test]
fn a_record_past_the_end_fails_the_list() {
    let size = size_of::<SYSTEM_PROCESS_INFORMATION>() as u32;

    for next in [size + 9, 2 * size + 8, u32::MAX] {
        records(&two_records(next)).expect_err("the second record does not lie in the list");
    }
    records(&[]).expect_err("a list with no record");
}

/// The list is read whole from a first buffer too small for it: the status the real call gives for a
/// short buffer is one `read_whole` grows on. A 16-byte buffer holds no record.
///
/// Mutant: the status the call returns for a short buffer is not among those `read_whole` grows on.
#[skuld::test]
fn the_real_call_grows_a_short_first_buffer() {
    let rows = list_from(16).expect("the process list, over a buffer that holds no record");

    assert_eq!(row_of(&rows, std::process::id()).id, ProcessId::current());
}

/// A pid wider than a `DWORD` fails the list, in the record's own field and in its creator's: it names no
/// process, and a pid cut to 32 bits would name another.
///
/// Mutant: the pid is cut to a `u32`.
#[cfg(target_pointer_width = "64")]
#[skuld::test]
fn a_pid_wider_than_a_dword_fails_the_list() {
    const WIDE: usize = u32::MAX as usize + 9;

    records(&record(WIDE, 4, 0)).expect_err("the record's own pid is too wide");
    records(&record(8, WIDE, 0)).expect_err("the creator's pid is too wide");
}
