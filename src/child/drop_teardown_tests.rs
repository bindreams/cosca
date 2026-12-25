//! The drop of an awaited teardown by an unwinding thread, which gives the child up. What the teardown then says is in
//! `tokio/child_tests.rs`.

/// Drops `held` as an unwind does whose sibling branch panicked. Answers the log's mark from just before.
pub(crate) fn drop_while_panicking(held: impl Sized) -> usize {
    let mark = crate::log_capture::mark();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = held;
        panic!("a sibling branch panicked");
    }));
    assert!(unwound.is_err());
    mark
}
