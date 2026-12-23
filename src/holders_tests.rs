//! The parts every platform shares: values in, values out.

use std::path::PathBuf;

use super::{others, proved, Holder, HolderReport};
use crate::identity::{Key, ProcessId};

/// Mutant: return `before`.
#[skuld::test]
fn an_identity_is_given_only_when_both_reads_agree() {
    let first = ProcessId::from_parts_for_test(41, Key::for_test(1));
    let later = ProcessId::from_parts_for_test(41, Key::for_test(2));

    for (before, after, expected) in [
        (Some(first), Some(first), Some(first)),
        (Some(first), Some(later), None),
        (Some(first), None, None),
        (None, Some(first), None),
        (None, None, None),
    ] {
        assert_eq!(proved(before, after), expected, "{before:?}, then {after:?}");
    }
}

/// Mutants: no filter for the caller; no sort; a pid named twice is listed twice.
#[skuld::test]
fn the_other_processes_are_each_listed_once_in_order_without_the_caller() {
    let own = 8;
    assert_eq!(others(vec![9, 4, 9, own, 7], own), [4, 7, 9]);
}

fn report(holders: Vec<Holder>, refused: usize, changed: usize) -> String {
    let path = PathBuf::from("/t/f");
    HolderReport {
        path,
        holders,
        refused,
        changed,
    }
    .to_string()
}

fn holder(pid: u32, image: Option<&str>) -> Holder {
    Holder {
        pid,
        id: None,
        image: image.map(PathBuf::from),
    }
}

/// Another user's process chooses the path of its program.
///
/// Mutants: the path asked about, or a program's, is printed raw; line separators, which are no control
/// characters, are.
#[skuld::test]
fn a_report_stays_one_line_whatever_its_paths_hold() {
    let mut report = HolderReport {
        path: PathBuf::from("/t/a\nb\u{1b}[2K\u{2028}é'\\"),
        holders: vec![holder(41, Some("/bin/x\r\ny\u{1b}[31m\u{85}"))],
        refused: 0,
        changed: 0,
    };
    let path = r"/t/a\nb\u{1b}[2K\u{2028}é'\";
    assert_eq!(
        report.to_string(),
        format!(r"{path} is used by 41 (/bin/x\r\ny\u{{1b}}[31m\u{{85}})")
    );

    report.holders.clear();
    assert_eq!(report.to_string(), format!("no process was found using {path}"));
}

/// Mutants: a clause is missing; it is missing beside a holder or beside the other clause; a holder's image is
/// left out.
#[skuld::test]
fn a_report_prints_one_line() {
    let two = || vec![holder(41, Some("/usr/bin/a")), holder(57, None)];

    assert_eq!(report(vec![], 0, 0), "no process was found using /t/f");
    assert_eq!(report(two(), 0, 0), "/t/f is used by 41 (/usr/bin/a), 57");
    assert_eq!(
        report(vec![], 3, 0),
        "no process was found using /t/f; 3 processes could not be looked at completely"
    );
    assert_eq!(
        report(two(), 1, 0),
        "/t/f is used by 41 (/usr/bin/a), 57; 1 process could not be looked at completely"
    );
    assert_eq!(
        report(vec![], 0, 1),
        "no process was found using /t/f; 1 process changed while it was looked at"
    );
    assert_eq!(
        report(vec![], 0, 3),
        "no process was found using /t/f; 3 processes changed while they were looked at"
    );
    assert_eq!(
        report(two(), 2, 1),
        "/t/f is used by 41 (/usr/bin/a), 57; 2 processes could not be looked at completely; 1 process changed while it was looked at"
    );
}
