//! Interpreting the kernel's return value: `interpret_written`.

use super::super::interpret_written;

/// Pins `interpret_written`'s `<= 0` failure guard (see its doc) with synthetic values,
/// since a real EFAULT is not easily provoked from safe Rust.
#[skuld::test]
fn a_zero_return_is_an_error_not_an_empty_list() {
    interpret_written(0).expect_err("0 means failure, not zero pids");
}

#[skuld::test]
fn a_negative_return_is_an_error() {
    interpret_written(-1).expect_err("a negative return is also a failure");
}

#[skuld::test]
fn a_positive_return_is_the_written_count() {
    assert_eq!(interpret_written(5).expect("5 is a valid count"), 5);
}

/// A group listing's answer, in bytes, is a count of pids; `0` with no `errno` is an empty group, and a
/// `0` with an `errno`, or any negative answer, is a failure.
///
/// Mutants: the bytes are taken as pids; a negative answer with no `errno` is an empty group; a `0`
/// with an `errno` is an empty group.
#[skuld::test]
fn a_group_listing_answer_is_its_pid_count_or_the_failure() {
    use super::super::group_listing_count;

    for (written, count) in [(4, 1), (8, 2), (12, 3), (0, 0)] {
        assert_eq!(
            group_listing_count(written, 0).expect("a listing"),
            count,
            "{written} bytes"
        );
    }
    for (written, errno) in [(0, libc::EPERM), (-1, libc::EINVAL), (-1, 0)] {
        let err = group_listing_count(written, errno).expect_err("a failed listing");
        let expected = (errno != 0).then_some(errno);
        assert_eq!(err.raw_os_error(), expected, "{written} with errno {errno}");
    }
}
