use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use super::{above_stdio, above_stdio_avoiding, above_stdio_keeping};

fn pipe() -> (OwnedFd, OwnedFd) {
    let (r, w) = std::io::pipe().expect("pipe");
    (OwnedFd::from(r), OwnedFd::from(w))
}

fn is_cloexec(fd: &OwnedFd) -> bool {
    // SAFETY: `fcntl` on an fd the caller owns.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) & libc::FD_CLOEXEC != 0 }
}

/// A descriptor already at 3 or above is returned as it is.
///
/// Mutant: it is always duplicated.
#[skuld::test]
fn a_descriptor_above_stdio_stays() {
    let (r, _w) = pipe();
    let at = r.as_raw_fd();
    assert!(at >= 3);
    assert_eq!(above_stdio(r).expect("above stdio").as_raw_fd(), at);
}

/// With stdio closed the lowest free numbers are stdio slots; the descriptor moves to 3 or above
/// and is close-on-exec. Runs in a re-exec'd child.
///
/// Mutant: `above_stdio` returns its argument unchanged.
#[skuld::test]
fn a_descriptor_in_a_stdio_slot_moves_above_it() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(fixture_above_stdio_with_stdio_closed));
}

#[skuld::test]
fn fixture_above_stdio_with_stdio_closed() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let saved = crate::test_child::close_stdio_keeping_a_copy();
    let (r, w) = pipe();
    let low = (r.as_raw_fd(), w.as_raw_fd());
    let moved = above_stdio(r);
    let outcome = moved
        .as_ref()
        .map(|fd| (fd.as_raw_fd(), is_cloexec(fd)))
        .map_err(ToString::to_string);
    drop(moved);
    drop(w);
    drop(saved);
    assert!(
        low.0 < 3 && low.1 < 3,
        "the precondition: the pipe landed in stdio slots {low:?}"
    );
    let (at, cloexec) = outcome.expect("the move succeeds");
    assert!(at >= 3, "moved to {at}");
    assert!(cloexec, "close-on-exec");
}

/// A move that fails hands the descriptor back, still in its slot. Runs in a re-exec'd child with
/// the descriptor limit too low for any number from 3 up.
///
/// Mutant: the descriptor is dropped when its move fails.
#[skuld::test]
fn a_failed_move_hands_the_descriptor_back() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_above_stdio_keeping_at_the_limit
    ));
}

#[skuld::test]
fn fixture_above_stdio_keeping_at_the_limit() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let saved = crate::test_child::close_stdio_keeping_a_copy();
    let (r, w) = pipe();
    let low = r.as_raw_fd();
    let limit = libc::rlimit {
        rlim_cur: 3,
        rlim_max: 3,
    };
    // SAFETY: lowers this fixture process's own descriptor limit.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    let kept = above_stdio_keeping(r);
    let outcome = match &kept {
        Ok(_) => None,
        Err((_, fd)) => Some(fd.as_raw_fd()),
    };
    let errno = kept.as_ref().err().and_then(|(e, _)| e.raw_os_error());
    drop(kept);
    drop(w);
    drop(saved);
    assert_eq!(set, 0, "lower the limit");
    assert!(low < 3, "the precondition: the pipe landed in a stdio slot");
    assert_eq!(outcome, Some(low), "the failed move hands the same descriptor back");
    assert_eq!(
        errno,
        Some(libc::EMFILE),
        "a limit with no number at 3 or above is a full table"
    );
}

/// A descriptor on a number to avoid moves to a close-on-exec dup on another, above stdio; one on
/// none stays.
///
/// Mutant: the descriptor stays on an avoided number; it is always duplicated.
#[skuld::test]
fn a_descriptor_on_an_avoided_number_moves_off_it() {
    let (r, w) = pipe();
    let (at, stays) = (r.as_raw_fd(), w.as_raw_fd());
    let moved = above_stdio_avoiding(r, &[at]).expect("the move");
    assert!(
        moved.as_raw_fd() != at && moved.as_raw_fd() >= 3,
        "moved from {at} to {moved:?}"
    );
    assert!(is_cloexec(&moved), "close-on-exec");
    assert_eq!(above_stdio_avoiding(w, &[at]).expect("no move").as_raw_fd(), stays);
}

/// A move with no number left below the descriptor limit is `F_DUPFD_CLOEXEC`'s `EMFILE`. Runs in a
/// re-exec'd child with the limit just above the descriptor and every number from 3 to it avoided.
///
/// Mutant: a failed move keeps the descriptor on its avoided number.
#[skuld::test]
fn a_move_with_no_number_left_is_emfile() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_above_stdio_avoiding_at_the_limit
    ));
}

#[skuld::test]
fn fixture_above_stdio_avoiding_at_the_limit() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let (r, _w) = pipe();
    let at = r.as_raw_fd();
    let avoid: Vec<RawFd> = (3..=at).collect();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this fixture process's own descriptor limit into `limit`.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(read, 0, "read the limit");
    limit.rlim_cur = libc::rlim_t::try_from(at + 1).expect("a descriptor number is positive");
    // SAFETY: lowers this fixture process's own descriptor limit.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    assert_eq!(set, 0, "lower the limit");
    let moved = above_stdio_avoiding(r, &avoid);
    assert_eq!(
        moved.map(|fd| fd.as_raw_fd()).map_err(|e| e.raw_os_error()),
        Err(Some(libc::EMFILE))
    );
}

/// A move whose only number left below the descriptor limit is one to avoid is also `EMFILE`: the
/// minimum for the next try is the limit itself, which `F_DUPFD_CLOEXEC` answers `EINVAL`.
///
/// Mutant: the error of that last try is returned as the kernel gave it.
#[skuld::test]
fn a_move_whose_last_free_number_is_avoided_is_emfile() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_above_stdio_avoiding_the_last_free_number
    ));
}

#[skuld::test]
fn fixture_above_stdio_avoiding_the_last_free_number() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let (r, w) = pipe();
    // The write end took the lowest number free after the read end's, so every number below it but the
    // read end's is taken: freeing it leaves it the only free number below a limit just above it.
    let last = w.as_raw_fd();
    drop(w);
    // SAFETY: `fcntl` on a number this process may not hold: `EBADF` says it is free.
    let free = unsafe { libc::fcntl(last, libc::F_GETFD) } == -1;
    assert!(free, "the precondition: {last} is free");
    let avoid: Vec<RawFd> = (3..=last).collect();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this fixture process's own descriptor limit into `limit`.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(read, 0, "read the limit");
    limit.rlim_cur = libc::rlim_t::try_from(last + 1).expect("a descriptor number is positive");
    // SAFETY: lowers this fixture process's own descriptor limit.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    assert_eq!(set, 0, "lower the limit");
    let moved = above_stdio_avoiding(r, &avoid);
    assert_eq!(
        moved.map(|fd| fd.as_raw_fd()).map_err(|e| e.raw_os_error()),
        Err(Some(libc::EMFILE))
    );
}
