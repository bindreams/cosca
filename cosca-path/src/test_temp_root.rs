//! Where the tests' temp directories go: the system's, or a root the developer names.
//!
//! The directories and files the tests take from `tempfile`'s default move to the root. A developer sets
//! the root to keep the many short-lived executables the tests write out of a directory an antivirus scans
//! on every write.
//!
//! On Unix the shim tests require that no ancestor of the root is group- or other-writable unless it is
//! sticky.
//!
//! A process that resolves the root publishes its decision in [`RESOLVED_ENV`] for the processes it starts:
//! the absolute path, or the empty string for the system's temp directory. They take it as is: they never
//! read `.env`, and they do not check that they can write to the root (the process that resolved it did,
//! under its own identity, which a re-exec may have dropped). The exception is a child started with
//! `env_clear()` (the shim rig's owner helper): it does not see [`RESOLVED_ENV`] and resolves from its own
//! working directory and environment.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Names the directory the tests make their temp directories in. A relative path is taken from the
/// directory the test binary starts in (the package's, under nextest and cargo). Unset or empty: the
/// system's temp directory.
pub const TEMP_ROOT_ENV: &str = "COSCA_TESTING_TEMP_ROOT";

/// What the process that resolved [`TEMP_ROOT_ENV`] decided, for the ones it starts: the absolute root, or
/// empty for the system's temp directory.
const RESOLVED_ENV: &str = "COSCA_TESTCFG_TEMP_ROOT_RESOLVED";

/// The file in the starting directory whose [`TEMP_ROOT_ENV`] line, when it has one, replaces the
/// environment's value. Other lines are not read.
const DOTENV: &str = ".env";

/// Points `tempfile` at the root, for this process and the ones it starts. Call it from a test binary's
/// `main` before any thread exists and before any temp file is made.
pub fn apply() {
    let root = match std::env::var_os(RESOLVED_ENV) {
        Some(decided) if decided.is_empty() => None,
        Some(decided) => Some(PathBuf::from(decided)),
        None => resolve(),
    };
    let Some(root) = root else { return };
    tempfile::env::override_temp_dir(&root)
        .unwrap_or_else(|set| panic!("{TEMP_ROOT_ENV}: the temp directory was already set to {set:?}"));
}

/// The absolute root the developer named, made and checked writable by this process; `None` for the
/// system's temp directory. Either way the decision is published for children.
fn resolve() -> Option<PathBuf> {
    let named = match from_dotenv() {
        Some(value) => Some(OsString::from(value)),
        None => std::env::var_os(TEMP_ROOT_ENV),
    };
    let Some(value) = named.filter(|value| !value.is_empty()) else {
        std::env::set_var(RESOLVED_ENV, "");
        return None;
    };
    let root = std::path::absolute(&value)
        .unwrap_or_else(|error| panic!("{TEMP_ROOT_ENV}={value:?} is not a usable path: {error}"));
    create_root(&root).unwrap_or_else(|error| panic!("{TEMP_ROOT_ENV}: cannot create {root:?}: {error}"));
    check_writable(&root);
    std::env::set_var(RESOLVED_ENV, &root);
    Some(root)
}

/// Panics, naming [`TEMP_ROOT_ENV`] and the path, if this process cannot create a file in `root`.
fn check_writable(root: &Path) {
    tempfile::tempfile_in(root)
        .unwrap_or_else(|error| panic!("{TEMP_ROOT_ENV}: this process cannot write to {root:?}: {error}"));
}

#[cfg(unix)]
fn create_root(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root)
}

#[cfg(not(unix))]
fn create_root(root: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(root)
}

/// [`TEMP_ROOT_ENV`]'s value in the starting directory's `.env`, if the file exists and names it.
///
/// Panics if the file cannot be read, or if the variable's own line does not parse.
fn from_dotenv() -> Option<String> {
    match std::fs::read(DOTENV) {
        Ok(bytes) => root_line(&bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("{TEMP_ROOT_ENV}: cannot read {DOTENV}: {error}"),
    }
}

/// [`TEMP_ROOT_ENV`]'s value in the bytes of a `.env` file; `None` if no line sets it.
///
/// Only the variable's own line is looked at, so no other line's encoding, quoting or syntax can change the
/// answer. The last such line wins. It is parsed by `dotenvy` alone: it can name only the environment in a
/// `$name`, and a value spanning lines is not supported.
///
/// Panics, naming the variable, if the file starts with a UTF-16 byte order mark or holds a NUL byte (Windows
/// PowerShell 5.1's `>` and `Out-File` write UTF-16), if that line is not UTF-8 or does not parse, or if its
/// value holds a `$` and expands to nothing.
pub(crate) fn root_line(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") || bytes.contains(&0) {
        panic!("{TEMP_ROOT_ENV}: {DOTENV} must be UTF-8, and this one is UTF-16 or holds a NUL byte");
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let line = bytes.split(|&byte| byte == b'\n').rev().find(|line| names_root(line))?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line)
        .unwrap_or_else(|_| panic!("{TEMP_ROOT_ENV}: the line of {DOTENV} that sets it is not UTF-8: {line:?}"));

    let mut entries = dotenvy::from_read_iter(line);
    let (key, value) = match entries.next() {
        Some(Ok(entry)) => entry,
        Some(Err(error)) => refuse(text, format_args!("does not parse: {error}")),
        None => refuse(text, "holds no assignment"),
    };
    if key != TEMP_ROOT_ENV || entries.next().is_some() {
        refuse(text, "is not one assignment of the variable");
    }
    // `dotenvy` expands an unset `$name` to nothing, which would read as "the system's directory".
    let written = text.split_once('=').map_or("", |(_, written)| written);
    if value.is_empty() && value_part(written).contains('$') {
        refuse(text, "expands to an empty value");
    }
    Some(value)
}

/// What is written after the `=`, up to an unquoted `#` that starts the text or follows whitespace.
fn value_part(written: &str) -> &str {
    let written = written.trim_start();
    let mut quote = None;
    let mut previous_blank = true;
    let mut chars = written.char_indices();
    while let Some((at, c)) = chars.next() {
        match (quote, c) {
            (None, '#') if previous_blank => return &written[..at],
            (None, '\'' | '"') => quote = Some(c),
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some(open), _) if open == c => quote = None,
            _ => {}
        }
        previous_blank = c.is_whitespace();
    }
    written
}

fn refuse(text: &str, why: impl std::fmt::Display) -> ! {
    panic!("{TEMP_ROOT_ENV}: the line {text:?} of {DOTENV} {why}")
}

/// Whether `line` starts as the variable's: after leading whitespace and an optional `export` and its
/// whitespace, the name, then whitespace, `=` or the end of the line.
fn names_root(line: &[u8]) -> bool {
    let line = line.trim_ascii_start();
    let line = match line.strip_prefix(b"export") {
        Some(after) if after.first().is_some_and(u8::is_ascii_whitespace) => after.trim_ascii_start(),
        _ => line,
    };
    line.strip_prefix(TEMP_ROOT_ENV.as_bytes()).is_some_and(|after| {
        after
            .first()
            .is_none_or(|byte| *byte == b'=' || byte.is_ascii_whitespace())
    })
}
