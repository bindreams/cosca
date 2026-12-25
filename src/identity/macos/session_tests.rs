//! The boot id in the bytes `kern.bootsessionuuid` wrote.

use super::boot_id_of;

/// The id is the text before the first NUL. A value with no NUL, a blank one (which would match
/// every boot's session) and one that is not UTF-8 are refused, each saying why.
///
/// Mutants: the blank guard is dropped; the text runs past the NUL; a value with no NUL is taken
/// whole.
#[skuld::test]
fn the_boot_id_is_the_non_empty_utf8_text_before_the_nul() {
    let uuid = "6F1E0C2A-5B1D-4E8A-9C3F-2D7B8A1E4F60";
    let rows: [(&[u8], Result<&str, &str>); 7] = [
        (b"6F1E0C2A-5B1D-4E8A-9C3F-2D7B8A1E4F60\0", Ok(uuid)),
        (b"6F1E0C2A-5B1D-4E8A-9C3F-2D7B8A1E4F60\0garbage", Ok(uuid)),
        (b"", Err("the value is not NUL-terminated")),
        (b"6F1E0C2A", Err("the value is not NUL-terminated")),
        (b"\0", Err("the value is empty")),
        (b" \n\0", Err("the value is empty")),
        (b"\xff\xfe\0", Err("the value is not UTF-8")),
    ];
    for (written, expected) in rows {
        assert_eq!(boot_id_of(written), expected, "{written:?}");
    }
}
