use super::Secret;
use crate::error::{Error, Report};
use crate::test_alloc;

/// `text` in UTF-16.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

#[skuld::test]
fn debug_is_redacted() {
    let both = [Secret::new("hunter2"), Secret::from_utf16(&wide("hunter2")).unwrap()];
    for secret in both {
        // The exact text: a `Debug` that prints the bytes shows them as numbers.
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    }
}

#[skuld::test]
fn new_exposes_its_bytes() {
    assert_eq!(Secret::new("pw").expose(), b"pw");
}

#[skuld::test]
fn new_takes_over_the_buffer_of_an_owned_input() {
    let bytes = b"hunter2".to_vec();
    let source = bytes.as_ptr();
    assert_eq!(Secret::new(bytes).expose().as_ptr(), source);

    let text = String::from("hunter2");
    let source = text.as_ptr();
    assert_eq!(Secret::new(text).expose().as_ptr(), source);
}

#[skuld::test]
fn a_secret_and_its_clone_are_zeroed_when_dropped() {
    let secret = Secret::new("hunter2");
    let clone = secret.clone();
    for secret in [secret, clone] {
        assert_eq!(test_alloc::zeroed_when_dropped(secret, Secret::expose), Some(true));
    }
}

#[skuld::test]
fn from_utf16_exposes_the_password_in_utf8() {
    // One character of each UTF-8 length, the last a surrogate pair, and a NUL, which is a unit like any other.
    let text = "p\u{e9}\u{20ac}\u{1f511}\0";
    assert_eq!(Secret::from_utf16(&wide(text)).unwrap().expose(), text.as_bytes());
    assert_eq!(Secret::from_utf16(&[]).unwrap().expose(), b"");
}

#[skuld::test]
fn from_utf16_writes_the_password_into_one_allocation_of_its_final_size() {
    // Three UTF-8 bytes per unit: a buffer sized by the units, or grown while it is filled, is resized or replaced.
    let text = "\u{20ac}".repeat(100);
    let units = wide(&text);
    let (secret, used) = test_alloc::measured(|| Secret::from_utf16(&units));
    assert_eq!(secret.unwrap().expose(), text.as_bytes());
    assert_eq!(
        (used.allocations, used.last_size, used.reallocations),
        (1, text.len(), 0)
    );
}

#[skuld::test]
fn from_utf16_refuses_invalid_utf16_and_says_nothing_of_the_content() {
    // A lone high surrogate, a lone low one and a reversed pair, at different places in different passwords.
    let invalid: [Vec<u16>; 3] = [
        [wide("hunter2"), vec![0xD800]].concat(),
        [vec![0xDFFF], wide("correct horse")].concat(),
        vec![0x0061, 0xDC00, 0xD800],
    ];
    let shown = invalid.map(|units| {
        let err = Secret::from_utf16(&units).expect_err("an unpaired surrogate");
        match &err {
            Error::Io(io) => assert_eq!(io.kind(), std::io::ErrorKind::InvalidInput, "{io:?}"),
            other => panic!("expected Io(InvalidInput), got {other:?}"),
        }
        format!("{err:?}\n{}", Report::new(&err))
    });
    // What differs between the inputs shows in none of the errors.
    assert_eq!(shown[0], shown[1]);
    assert_eq!(shown[0], shown[2]);
}
