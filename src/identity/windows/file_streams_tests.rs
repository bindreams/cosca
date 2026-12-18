//! The stream questions against real files, and the reading of their answers.

use std::io::ErrorKind;
use std::os::windows::io::AsHandle as _;

use super::{
    alternate_streams, alternate_streams_from, names_stream, open_stream, streams, until_none_is_gone, StreamName,
};

fn name(text: &str) -> StreamName {
    StreamName(text.encode_utf16().collect())
}

/// A temporary file with the streams `first` and `second`.
fn file_with_streams() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    for stream in ["first", "second"] {
        std::fs::write(stream_path(&file, stream), b"stream").expect("write a stream");
    }
    file
}

fn stream_path(file: &tempfile::NamedTempFile, stream: &str) -> std::ffi::OsString {
    let mut path = file.path().as_os_str().to_owned();
    path.push(format!(":{stream}"));
    path
}

/// Also from a 16-byte buffer, which holds no record.
///
/// Mutants: the unnamed stream is listed; the walk stops after the first record; the status a short buffer
/// gets is not one `read_whole` grows on.
#[skuld::test]
fn the_alternate_streams_of_a_file_are_listed() {
    let file = file_with_streams();
    let expected = [name(":first:$DATA"), name(":second:$DATA")];

    let mut listed = alternate_streams(file.as_file().as_handle()).expect("the streams");
    let mut grown = alternate_streams_from(file.as_file().as_handle(), 16).expect("the streams, by a short buffer");

    listed.sort_by(|a, b| a.0.cmp(&b.0));
    grown.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(listed, expected);
    assert_eq!(grown, expected);
}

/// A stream deleted after it was listed. Nobody holds it, or it would still be there, marked for deletion.
///
/// Mutant: the failed open is an error.
#[skuld::test]
fn a_stream_that_is_gone_is_not_opened() {
    let file = file_with_streams();
    std::fs::remove_file(stream_path(&file, "first")).expect("delete a stream");

    let open = |stream| open_stream(file.as_file().as_handle(), &name(stream)).expect("an answer");

    assert!(open(":first:$DATA").is_none());
    assert!(open(":second:$DATA").is_some());
}

/// The file was marked for deletion after it was opened: its streams may still have holders.
///
/// Mutant: a stream that does not open is gone, whatever the error.
#[skuld::test]
fn a_stream_of_a_file_marked_for_deletion_is_an_error() {
    let file = file_with_streams();
    std::fs::remove_file(file.path()).expect("mark the file for deletion");

    let error = open_stream(file.as_file().as_handle(), &name(":first:$DATA")).expect_err("it is being deleted");

    let code = crate::error::first_os_code(&error);
    assert_eq!(
        code,
        Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32),
        "{error:?}"
    );
    assert_ne!(error.kind(), ErrorKind::NotFound);
}

/// Mutants: any colon names a stream; the type is compared with its case; a colon in a directory's name
/// counts.
#[skuld::test]
fn a_path_names_a_stream_by_its_last_component() {
    for (path, expected) in [
        (r"\d\f", false),
        (r"\d\f:s", true),
        (r"\d\f:s:$DATA", true),
        (r"\d\f:s:$data", true),
        (r"\d\f::$DATA", false),
        (r"\d\f::$data", false),
        (r"\d:$I30:$INDEX_ALLOCATION", false),
        (r"\d:s\f", false),
        (r"\", false),
        ("", false),
    ] {
        let units: Vec<u16> = path.encode_utf16().collect();
        assert_eq!(names_stream(&units), expected, "{path}");
    }
}

/// One record of a stream list: the offset of the next, then the length of the name in bytes and the name.
fn record(next: u32, length: u32, name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(next.to_ne_bytes());
    bytes.extend(length.to_ne_bytes());
    bytes.extend([0; 16]); // the two sizes
    bytes.extend(name.encode_utf16().flat_map(u16::to_ne_bytes));
    bytes
}

/// A list that does not lie whole in the answer fails, never shortens: a short list would leave out a
/// stream's users. No bytes at all is what a directory without streams gets.
///
/// Mutants: a name past the end is cut; no bytes is malformed.
#[skuld::test]
fn a_stream_list_past_the_end_is_an_error() {
    assert_eq!(streams(&record(0, 4, ":s")).expect("a well-formed list"), [name(":s")]);
    assert_eq!(streams(&[]).expect("no streams"), []);

    streams(&record(0, 6, ":s")).expect_err("the name runs past the end");
    streams(&record(64, 4, ":s")).expect_err("the next record is past the end");
    streams(&[0; 8]).expect_err("the record runs past the end");
}

// Streams that go while they are asked about -----

/// What [`until_none_is_gone`] visited over `lists`, taken in order, when the names of `gone` do not open; and
/// its answer.
fn visited(lists: &[&[&str]], gone: &[&str]) -> (Vec<String>, std::io::Result<()>) {
    let mut lists = lists.iter();
    let mut visited = Vec::new();
    let answer = until_none_is_gone(
        || {
            let names = lists.next().expect("a list was taken that the test does not state");
            Ok(names.iter().map(|text| name(text)).collect())
        },
        |stream| {
            let text = String::from_utf16_lossy(&stream.0);
            let opens = !gone.contains(&text.as_str());
            visited.push(text);
            Ok(opens)
        },
    );
    assert!(lists.next().is_none(), "a stated list was not taken");
    (visited, answer)
}

/// A stream renamed between the list and its open is asked about under its new name.
///
/// Mutant: a stream that is gone is skipped.
#[skuld::test]
fn a_stream_renamed_after_the_list_is_found_in_the_next_one() {
    let (visited, answer) = visited(&[&["a", "old", "b"], &["a", "new", "b"]], &["old"]);

    answer.expect("every stream of the second list opened");
    assert_eq!(visited, ["a", "old", "b", "a", "new", "b"]);
}

/// Streams that go one after the other are no error.
///
/// Mutant: a stream gone in a second list is an error whatever its name.
#[skuld::test]
fn another_stream_gone_takes_another_list() {
    let (visited, answer) = visited(&[&["a"], &["b"], &["c"]], &["a", "b"]);

    answer.expect("the stream of the last list opened");
    assert_eq!(visited, ["a", "b", "c"]);
}

/// Mutant: the names gone before are forgotten, and a third list is taken.
#[skuld::test]
fn a_stream_that_is_listed_and_never_opens_is_an_error() {
    let (visited, answer) = visited(&[&["a", "b"], &["a", "b"]], &["b"]);

    let error = answer.expect_err("`b` was gone twice running");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(visited, ["a", "b", "a", "b"]);
}
