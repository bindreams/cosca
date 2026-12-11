use super::*;

/// The NUL refusal must name WHICH field carried it. One checker serves the working directory, the
/// command line, every argv token and the elevated launch's fields, so a fixed message would report
/// a NUL in the command line as a broken working directory.
#[skuld::test]
fn a_nul_refusal_names_the_field_that_carried_it() {
    let said = |e: &crate::error::Error| crate::error::said(e);
    let cwd = ensure_no_nul_wide("working directory", OsStr::new("a\u{0}b")).unwrap_err();
    assert!(said(&cwd).contains("working directory"), "{cwd:?}");
    let line = ensure_no_nul_wide("command line", OsStr::new("a\u{0}b")).unwrap_err();
    assert!(said(&line).contains("command line"), "{line:?}");
    assert!(
        !said(&line).contains("working directory"),
        "a command line is not the working directory: {line:?}"
    );
}

/// [`debug_assert_no_nul_wide`] promises to fail LOUDLY the moment resolution grows a return that
/// is not `is_file`-gated. An assert nobody fires is indistinguishable from an assert whose
/// condition was inverted or dropped, so the promise is worth a probe of its own.
///
/// `debug_assertions`-only: the assert is compiled out of a release build by design, so in CI's
/// `--release --lib` leg the expected panic would never arrive and a working crate would go red.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "program image contains an embedded NUL")]
fn debug_assert_no_nul_wide_panics_on_an_embedded_nul() {
    debug_assert_no_nul_wide("program image", OsStr::new("a\u{0}b"));
}
