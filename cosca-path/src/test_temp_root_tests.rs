use crate::test_temp_root::root_line;

/// The root's value from a `.env` made of `lines`.
fn root(lines: &[&str]) -> Option<String> {
    root_line(lines.join("\n").as_bytes())
}

/// A leading UTF-8 byte order mark, which Notepad and Windows PowerShell write, does not hide a first-line
/// setting.
///
/// Mutant: the mark is not stripped.
#[skuld::test]
fn a_byte_order_mark_before_the_first_line_is_skipped() {
    assert_eq!(
        root_line(b"\xEF\xBB\xBFCOSCA_TESTING_TEMP_ROOT=D:/x\n"),
        Some("D:/x".into())
    );
}

/// `export` takes any whitespace, a tab as well as a space, before the name.
///
/// Mutant: `export` is recognised only before a space.
#[skuld::test]
fn export_takes_a_tab() {
    assert_eq!(root(&["export\tCOSCA_TESTING_TEMP_ROOT=D:/x"]), Some("D:/x".into()));
}

/// The variable's own line that does not parse stops the run, naming the variable: an unquoted backslash
/// is an escape that has no meaning here.
///
/// Mutant: a line that does not parse is skipped.
#[skuld::test]
#[should_panic(expected = "does not parse")]
fn an_unquoted_backslash_does_not_parse() {
    root(&[r"COSCA_TESTING_TEMP_ROOT=D:\cosca-tmp"]);
}

/// An unquoted space does not parse either.
///
/// Mutant: a line that does not parse is skipped.
#[skuld::test]
#[should_panic(expected = "does not parse")]
fn an_unquoted_space_does_not_parse() {
    root(&["COSCA_TESTING_TEMP_ROOT=D:/my dir"]);
}

/// A line that names the variable without `=` is the variable's line and does not parse.
///
/// Mutant: a line without `=` is taken for another variable's.
#[skuld::test]
#[should_panic(expected = "does not parse")]
fn a_line_naming_the_variable_without_an_equals_sign_does_not_parse() {
    root(&["COSCA_TESTING_TEMP_ROOT D:/x"]);
}

/// A line that is not UTF-8 and is not the variable's is never decoded.
///
/// Mutant: the whole file is decoded or parsed.
#[skuld::test]
fn a_line_of_another_variable_that_is_not_utf8_is_skipped() {
    assert_eq!(
        root_line(b"OTHER=caf\xE9\nCOSCA_TESTING_TEMP_ROOT=D:/x\n"),
        Some("D:/x".into())
    );
}

/// Another line's unbalanced quote, before or after the variable's line, does not absorb it.
///
/// Mutant: the whole file is parsed.
#[skuld::test]
fn an_unbalanced_quote_on_another_line_does_not_reach_the_roots() {
    let before = root(&["A=it's", "COSCA_TESTING_TEMP_ROOT=D:/x"]);
    let around = root(&["A=it's", "COSCA_TESTING_TEMP_ROOT=D:/x", "B=it's"]);
    assert_eq!((before, around), (Some("D:/x".into()), Some("D:/x".into())));
}

/// A key set twice takes its last value, as `dotenvy` does.
///
/// Mutant: the first line is taken.
#[skuld::test]
fn the_last_line_of_a_repeated_key_wins() {
    assert_eq!(
        root(&["COSCA_TESTING_TEMP_ROOT=D:/a", "COSCA_TESTING_TEMP_ROOT=D:/b"]),
        Some("D:/b".into())
    );
}

/// A `$name` that expands to nothing leaves no root: the line is refused, not read as "the system's".
///
/// Mutant: the expanded value is taken as it is.
#[skuld::test]
#[should_panic(expected = "expands to an empty value")]
fn a_value_that_expands_to_nothing_is_refused() {
    // Nothing sets this name.
    root(&["COSCA_TESTING_TEMP_ROOT=${COSCA_TESTCFG_NEVER_SET_FOR_THIS_TEST}"]);
}

/// A `$` in a trailing comment is not in the value: an explicit empty value stays the system's directory.
///
/// Mutant: the `$` is looked for in the whole line.
#[skuld::test]
fn a_dollar_in_a_trailing_comment_does_not_refuse_an_explicit_empty_value() {
    assert_eq!(
        root(&[r#"COSCA_TESTING_TEMP_ROOT="" # was $HOME/tmp"#]),
        Some(String::new())
    );
}

/// A file Windows PowerShell 5.1's `>` or `Out-File` wrote is UTF-16: it stops the run, saying the file must
/// be UTF-8, whichever byte order mark it has.
///
/// Mutant: only the UTF-8 mark is looked for, so the file is read as if it set nothing.
#[skuld::test]
fn a_utf_16_file_is_refused() {
    let little: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain("COSCA_TESTING_TEMP_ROOT=D:/x".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let big: Vec<u8> = [0xFE, 0xFF]
        .into_iter()
        .chain("COSCA_TESTING_TEMP_ROOT=D:/x".encode_utf16().flat_map(u16::to_be_bytes))
        .collect();
    for bytes in [little, big] {
        let message = std::panic::catch_unwind(|| root_line(&bytes))
            .expect_err("a UTF-16 file must panic")
            .downcast::<String>()
            .expect("a formatted panic message");
        assert!(
            message.contains("COSCA_TESTING_TEMP_ROOT") && message.contains("must be UTF-8"),
            "{message}"
        );
    }
}

/// A UTF-16 byte order mark refuses the file by itself, in either byte order, with no NUL byte after it.
///
/// Mutant: only a NUL byte is looked for.
#[skuld::test]
fn a_utf_16_mark_alone_is_refused() {
    for bytes in [&b"\xFF\xFEA=b\n"[..], &b"\xFE\xFFA=b\n"[..]] {
        assert!(std::panic::catch_unwind(|| root_line(bytes)).is_err());
    }
}

/// A NUL byte anywhere marks the file as not UTF-8 text (UTF-16 without a mark, for one).
///
/// Mutant: only a leading UTF-16 mark is looked for.
#[skuld::test]
#[should_panic(expected = "must be UTF-8")]
fn a_nul_byte_is_refused() {
    root_line(b"A=b\0\nCOSCA_TESTING_TEMP_ROOT=D:/x\n");
}

/// A single-quoted value is literal: its backslashes stay.
///
/// Mutant: the quoted value is unescaped.
#[skuld::test]
fn a_single_quoted_value_is_literal() {
    assert_eq!(
        root(&[r"COSCA_TESTING_TEMP_ROOT='D:\cosca-tmp'"]),
        Some(r"D:\cosca-tmp".into())
    );
}

/// A file with no such line sets nothing.
///
/// Mutant: another variable's line, or a comment, is taken for the root's.
#[skuld::test]
fn no_line_for_the_variable_sets_nothing() {
    assert_eq!(
        root(&[
            "# COSCA_TESTING_TEMP_ROOT=D:/x",
            "COSCA_TESTING_TEMP_ROOT_OTHER=D:/y",
            "A=b"
        ]),
        None
    );
}
