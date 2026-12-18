use super::{
    exiting_from_stat, parse_flags, parse_num_threads, parse_pgrp, parse_ppid, parse_starttime_jiffies, parse_state,
    parse_status_number, running_from_stat, stat_fixture, stat_fixture_with_threads, Task, PF_EXITING,
};
use crate::identity::Liveness;

fn tok(v: u64) -> u64 {
    v
}

// After the comm field's LAST ')', the whitespace-split tail starts at field 3
// (state, index 0); starttime is field 22 (index 19).
#[skuld::test]
fn parses_simple_stat() {
    let stat = b"1234 (my proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 8675309 0 0";
    assert_eq!(parse_starttime_jiffies(stat), Some(8675309));
    assert_eq!(parse_state(stat), Some(b'S'));
}

#[skuld::test]
fn handles_comm_containing_parens_and_spaces() {
    // comm = "a) b" — embedded ')' and space; rposition(')') must find the LAST one.
    let stat = b"7 (a) b) R 0 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55 0 0";
    assert_eq!(parse_starttime_jiffies(stat), Some(55));
    assert_eq!(parse_state(stat), Some(b'R'));
}

// ppid is field 4 (index 1 of the post-comm tail). Comm-safe via the LAST ')'.
#[skuld::test]
fn parses_ppid_simple() {
    let stat = b"1234 (my proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 8675309 0 0";
    assert_eq!(parse_ppid(stat), Some(1));
}

#[skuld::test]
fn parses_ppid_with_comm_containing_parens_and_spaces() {
    // comm = "a) b" — embedded ')' and space; ppid (field 4) must still be 7.
    let stat = b"9 (a) b) R 7 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55 0 0";
    assert_eq!(parse_ppid(stat), Some(7));
}

#[skuld::test]
fn ppid_rejects_truncated_stat() {
    let stat = b"1 (init) S"; // no ppid token after the state
    assert_eq!(parse_ppid(stat), None);
}

/// Field 5 is the process-group id. Offsets are anchored on the last ')', so a
/// comm containing spaces and parens must not shift the answer.
#[skuld::test]
fn parse_pgrp_reads_field_five() {
    // pid 1234, comm "sh", state S, ppid 1, pgrp 4321, session 4321, ...
    let stat = b"1234 (sh) S 1 4321 4321 0 -1 4194304 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0";
    assert_eq!(parse_pgrp(stat), Some(4321));
}

#[skuld::test]
fn parse_pgrp_survives_a_hostile_comm() {
    let stat = b"1234 (evil ) S 9 9 9) S 1 4321 4321 0 -1 4194304 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0";
    assert_eq!(parse_pgrp(stat), Some(4321));
}

#[skuld::test]
fn parse_pgrp_rejects_a_truncated_record() {
    assert_eq!(parse_pgrp(b"1234 (sh) S 1"), None);
    assert_eq!(parse_pgrp(b"no parens here"), None);
}

/// Field 9 is the task's flags (index 6 of the tail). The values are measured: a single-thread root
/// before its exit `0x400140`, held inside it `0x40014c` (`PF_EXITING` and, with it, `0x8`).
#[skuld::test]
fn parse_flags_reads_field_nine() {
    let before = b"1234 (sh) S 1 4321 4321 0 -1 4194624 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0";
    let held = b"1234 (sh) S 1 4321 4321 0 -1 4194636 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0";
    assert_eq!(parse_flags(before), Some(0x40_0140));
    assert_eq!(parse_flags(held), Some(0x40_014c));
}

#[skuld::test]
fn parse_flags_survives_a_hostile_comm() {
    let stat = b"1234 (evil ) S 9 9 9 4) S 1 4321 4321 0 -1 4194636 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0";
    assert_eq!(parse_flags(stat), Some(0x40_014c));
}

#[skuld::test]
fn parse_flags_rejects_a_record_without_a_flags_field() {
    assert_eq!(parse_flags(b"1234 (sh) S 1 4321 4321 0 -1"), None);
    assert_eq!(parse_flags(b"1234 (sh) S 1 4321 4321 0 -1 many"), None);
    assert_eq!(parse_flags(b"no parens here"), None);
}

/// The exit sets `0x4` beside other bits, so the test is the bit, not equality: it holds for the
/// value measured while held, for a zombie's (`0x40814c`), and not for a record before the exit.
/// Mutant: `flags == PF_EXITING`.
#[skuld::test]
fn exiting_from_stat_tests_the_exit_bit() {
    let with =
        |flags: u32| format!("1234 (sh) S 1 4321 4321 0 -1 {flags} 100 0 0 0 1 2 3 4 20 0 1 0 987 0 0").into_bytes();
    assert_eq!(PF_EXITING, 0x4);
    assert_eq!(exiting_from_stat(&with(0x40_0140)), Some(false));
    assert_eq!(exiting_from_stat(&with(0x40_014c)), Some(true));
    assert_eq!(exiting_from_stat(&with(0x40_814c)), Some(true));
    assert_eq!(
        exiting_from_stat(&with(0x8)),
        Some(false),
        "0x8 alone is not the exit flag"
    );
    assert_eq!(exiting_from_stat(b"1234 (sh) S 1"), None);
}

#[skuld::test]
fn detects_zombie_state() {
    let stat = b"9 (gone) Z 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0";
    assert_eq!(parse_state(stat), Some(b'Z'));
}

#[skuld::test]
fn rejects_truncated_stat() {
    let stat = b"1 (init) S 0 1 1"; // far fewer than 22 fields
    assert_eq!(parse_starttime_jiffies(stat), None);
    assert_eq!(parse_state(stat), Some(b'S')); // state still readable here
}

#[skuld::test]
fn parse_state_of_a_record_without_a_state_field_is_none() {
    assert_eq!(parse_state(b""), None);
    assert_eq!(parse_state(b"42 (comm)"), None);
}

#[skuld::test]
fn rejects_missing_close_paren() {
    let stat = b"1 (init S 0 1";
    assert_eq!(parse_starttime_jiffies(stat), None);
    assert_eq!(parse_state(stat), None);
}

// running_from_stat =====

#[skuld::test]
fn running_from_stat_running_state_matching_token() {
    let stat = stat_fixture("R", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Alive
    );
}

#[skuld::test]
fn running_from_stat_sleeping_state_matching_token() {
    let stat = stat_fixture("S", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Alive
    );
}

#[skuld::test]
fn running_from_stat_zombie_is_dead() {
    let stat = stat_fixture("Z", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Dead
    );
}

/// A zombie `stat` whose process still has `threads` live threads: the fixture's `num_threads` (field
/// 20, the `1` after `priority nice`) changed.
fn zombie_with_threads(threads: u64) -> Vec<u8> {
    stat_fixture_with_threads("Z", 8675309, threads)
}

/// A process whose leader thread exited while another still runs shows `Z` and the live threads: it
/// has not exited. Mutant: any `Z` is dead.
#[skuld::test]
fn running_from_stat_zombie_leader_with_a_live_thread_is_alive() {
    let stat = zombie_with_threads(2);
    assert_eq!(parse_num_threads(&stat), Some(2));
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Alive
    );
}

#[skuld::test]
fn running_from_stat_zombie_with_one_thread_is_dead() {
    assert_eq!(parse_num_threads(&zombie_with_threads(1)), Some(1));
    assert_eq!(
        running_from_stat(&zombie_with_threads(1), tok(8675309), Task::GroupLeader),
        Liveness::Dead
    );
}

/// A zombie thread that leads no group has exited whatever its group's count says: a ptraced thread a
/// tracer has not reaped is counted in it, so the count is 2 or more (Linux 6.8: `Z`, `num_threads`
/// 2). The count's being unreadable changes nothing. Mutant: a zombie thread read by its thread count.
#[skuld::test]
fn running_from_stat_zombie_thread_is_dead_whatever_the_thread_count() {
    for threads in [1, 2, 5] {
        assert_eq!(
            running_from_stat(&zombie_with_threads(threads), tok(8675309), Task::Thread),
            Liveness::Dead,
            "{threads} threads"
        );
    }
    let unreadable = String::from_utf8(stat_fixture("Z", 8675309))
        .expect("a utf-8 fixture")
        .replacen(" 20 0 1 0 ", " 20 0 many 0 ", 1)
        .into_bytes();
    assert_eq!(
        running_from_stat(&unreadable, tok(8675309), Task::Thread),
        Liveness::Dead
    );
}

/// A thread that runs, or whose process another holds, is read as it is for a leader.
#[skuld::test]
fn running_from_stat_thread_that_runs_is_alive_and_one_of_another_start_is_dead() {
    let stat = stat_fixture_with_threads("S", 8675309, 2);
    assert_eq!(running_from_stat(&stat, tok(8675309), Task::Thread), Liveness::Alive);
    assert_eq!(running_from_stat(&stat, tok(9999999), Task::Thread), Liveness::Dead);
    assert_eq!(
        running_from_stat(&stat_fixture("X", 8675309), tok(8675309), Task::Thread),
        Liveness::Dead
    );
}

/// A `Z` whose thread count cannot be read could be a leader with live threads: not evidence of death.
/// Mutant: an unreadable count is taken as a single thread.
#[skuld::test]
fn running_from_stat_zombie_with_an_unreadable_thread_count_is_unknown() {
    let stat = String::from_utf8(stat_fixture("Z", 8675309))
        .expect("a utf-8 fixture")
        .replacen(" 20 0 1 0 ", " 20 0 many 0 ", 1)
        .into_bytes();
    assert_eq!(parse_num_threads(&stat), None);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Unknown
    );
}

/// A record cut off before `starttime` is `Unknown`; one cut off before `num_threads` has none.
#[skuld::test]
fn a_truncated_record_parses_to_nothing_and_is_unknown() {
    let stat = b"1234 (myproc) Z 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 2";
    assert_eq!(parse_num_threads(stat), Some(2));
    assert_eq!(parse_starttime_jiffies(stat), None);
    assert_eq!(
        running_from_stat(stat, tok(8675309), Task::GroupLeader),
        Liveness::Unknown
    );
    assert_eq!(
        parse_num_threads(b"1234 (myproc) Z 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0"),
        None
    );
}

#[skuld::test]
fn running_from_stat_dead_uppercase_is_dead() {
    let stat = stat_fixture("X", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Dead
    );
}

#[skuld::test]
fn running_from_stat_dead_lowercase_is_dead() {
    let stat = stat_fixture("x", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(8675309), Task::GroupLeader),
        Liveness::Dead
    );
}

#[skuld::test]
fn running_from_stat_token_mismatch_is_dead() {
    let stat = stat_fixture("R", 8675309);
    assert_eq!(
        running_from_stat(&stat, tok(9999999), Task::GroupLeader),
        Liveness::Dead
    );
}

#[skuld::test]
fn running_from_stat_unparseable_record_is_unknown() {
    // We read the file, so the process is there — we just could not read its state.
    // Distinct from a token mismatch, which positively identifies a stranger.
    assert_eq!(
        running_from_stat(b"not a stat line at all", tok(1), Task::GroupLeader),
        Liveness::Unknown
    );
}

/// Mutant: the name matches anywhere in a line.
#[skuld::test]
fn a_number_is_read_from_its_line_of_status() {
    let status = b"Name:\tFDSize: 9\nUmask:\t0022\nState:\tS (sleeping)\nFDSize:\t64\nGroups:\t4 24\nThreads:\t3\nvoluntary_ctxt_switches:\t1\n";
    assert_eq!(parse_status_number(status, "FDSize:"), Some(64));
    assert_eq!(parse_status_number(status, "Threads:"), Some(3));
    assert_eq!(parse_status_number(b"FDSize:\t0\n", "FDSize:"), Some(0));
    assert_eq!(parse_status_number(status, "Missing:"), None);
    assert_eq!(parse_status_number(b"Name:\tx\nFDSize:\tmany\n", "FDSize:"), None);
    assert_eq!(parse_status_number(b"Name:\tx\nThreads:\n", "Threads:"), None);
}
