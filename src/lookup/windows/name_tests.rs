use super::*;
use crate::lookup::lookup_tests::assert_refused_on_shape;
use crate::lookup::windows::drive_relative;

fn spelling(n: &str) -> windows::OsString {
    windows::OsString::from(n)
}

fn parsed(n: &str) -> windows::PathBuf {
    windows::PathBuf::parse(n).unwrap()
}

fn refuse(program: &OsStr) -> Result<(), Error> {
    Name::new(program).map(drop)
}

// The filenames looked for =====

// `.exe` belongs to names that get SEARCHED, not to files that get LOADED, so the rule differs by
// shape.
//
// SEARCHED (bare): one candidate, `tool.exe`. Measured on real Windows CI (amd64 and arm64):
// `CreateProcessW` with a NULL `lpApplicationName`, `cmd.exe`, `pwsh` 7, and Windows PowerShell
// 5.1 all refuse to run an extensionless PE by bare name, so an extensionless fallback candidate
// would run on none of those four surfaces. `PATHEXT` has no entry
// meaning "try the bare name", so there is nothing to be compatible with either. Those same three
// shells (unlike `CreateProcessW`) DO resolve a bare DOTTED name via PATHEXT (`foo.bar` runs
// `foo.bar.exe`), so `python3.11` finds `python3.11.exe`.
//
// LOADED (located): the exact name FIRST, always. The PE format makes no extension normative and
// `CreateProcessW` documents "no default extension is assumed" for the `lpApplicationName` this
// resolver feeds, so a file the caller named by path must stay nameable. A second `.exe` candidate
// follows ONLY when the name has no extension at all, keeping `executable("bin/my-program")`
// portable while leaving a dotted name (`thing.bin`) with exactly one candidate.
//
// See `located_filenames`'s doc for the full rationale, including why
// exactly `.exe`/`.com` (not scripts).
//
// A BARE name asserts there is exactly ONE candidate: a second, never-matching candidate would
// pass a weaker assertion while an ambient extensionless file could win in some directory. A LOCATED name may have
// two, but only when it carries no extension and names a file — see `takes_the_exe_fallback`.

/// The filenames the name `n` is looked for as.
fn candidate(n: &str) -> Vec<String> {
    let filenames = match name_kind(&parsed(n)) {
        NameKind::Bare => vec![searched_filename(&spelling(n))],
        NameKind::Relative | NameKind::Absolute => located_filenames(&spelling(n)),
    };
    filenames.iter().map(|c| c.to_str().unwrap().to_owned()).collect()
}

#[skuld::test]
fn bare_extensionless_name_gets_only_the_exe_candidate() {
    // Mutant: `tool` is a second candidate.
    let got = candidate("tool");
    assert_eq!(got, vec!["tool.exe"], "{got:?}");
}

#[skuld::test]
fn dotted_name_without_a_loadable_extension_still_gets_exe_appended() {
    // `python3.11.exe` is what every shell finds for `python3.11`. Mutant: a name with a dot is left as it is.
    let got = candidate("python3.11");
    assert_eq!(got, vec!["python3.11.exe"], "{got:?}");
}

#[skuld::test]
fn a_name_already_ending_in_exe_is_not_doubled() {
    let got = candidate("tool.exe");
    assert_eq!(got, vec!["tool.exe"], "{got:?}");
}

#[skuld::test]
fn the_exe_extension_check_is_case_insensitive() {
    // Catches a `== ".exe"` (exact-case) comparison: `TOOL.EXE`/`Tool.Exe` must not become
    // `TOOL.EXE.exe`/`Tool.Exe.exe`.
    assert_eq!(candidate("TOOL.EXE"), vec!["TOOL.EXE"]);
    assert_eq!(candidate("Tool.Exe"), vec!["Tool.Exe"]);
}

#[skuld::test]
fn a_com_extension_is_in_the_allowlist() {
    // `more.com`/`chcp.com`/`tree.com` are ordinary PEs shipped in System32 with a cosmetic `.com`
    // extension; `.com` missing from the allowlist would break resolving them.
    let got = candidate("more.com");
    assert_eq!(got, vec!["more.com"], "{got:?}");
}

#[skuld::test]
fn a_bat_extension_is_not_yet_in_the_allowlist() {
    // Batch resolution is a separate, not-yet-implemented feature (planned as its own follow-up),
    // not a statement that scripts are unsafe — see `located_filenames`'s doc. Until it lands,
    // `.bat` is treated like any other non-`.exe`/`.com` dotted name: `.exe` is appended, which
    // will simply miss.
    let got = candidate("tool.bat");
    assert_eq!(got, vec!["tool.bat.exe"], "{got:?}");
}

#[skuld::test]
fn a_located_name_tries_the_exact_name_before_the_exe_one() {
    // The `.exe` convention belongs to names that get SEARCHED, not to files that get LOADED:
    // the PE/COFF format makes no extension normative, and `CreateProcessW` documents
    // "no default extension is assumed" for the `lpApplicationName` this resolver feeds. So a
    // pathed name keeps naming the file the caller wrote — exact FIRST — while still appending
    // `.exe` as a fallback so `executable("bin/my-program")` stays portable across platforms.
    //
    // Mutants: the exact candidate is dropped, so an extensionless PE cannot be named; the `.exe` one is.
    let got = candidate("bin/my-program");
    assert_eq!(got, vec!["bin/my-program", "bin/my-program.exe"], "{got:?}");
}

#[skuld::test]
fn a_located_dotted_name_gets_only_the_exact_candidate() {
    // `.bin` is not a LOADABLE extension, but it IS an extension. Appending here would let
    // `executable(r"tools\thing.bin")` resolve to `thing.bin.exe` when `thing.bin` is absent, a file a
    // writer of that directory could plant. One candidate, the name as written.
    let got = candidate(r"tools\thing.bin");
    assert_eq!(got, vec![r"tools\thing.bin"], "{got:?}");
}

#[skuld::test]
fn a_located_name_with_only_a_leading_dot_still_gets_the_exe_fallback() {
    // `Path::extension()` treats a leading dot as part of the stem, not an extension separator,
    // so `.helper` has NO extension and keeps the portable `.exe` fallback.
    let got = candidate(r"bin\.helper");
    assert_eq!(got, vec![r"bin\.helper", r"bin\.helper.exe"], "{got:?}");
}

#[skuld::test]
fn a_located_name_already_ending_in_exe_or_com_gets_one_candidate() {
    // Nothing to append: appending would only ever produce `x.exe.exe`, which names a file the
    // caller did not write. One candidate, same as the bare case.
    for n in [r"bin\tool.exe", r"bin\TOOL.EXE", r"bin\more.com", r"bin\.exe"] {
        let got = candidate(n);
        assert_eq!(got.len(), 1, "{n:?} -> {got:?}");
        assert_eq!(got[0], n, "{got:?}");
    }
}

#[skuld::test]
fn a_separator_terminated_located_name_gets_no_exe_fallback() {
    // Appending to a name that ends in a separator produces a DOTFILE INSIDE the named directory —
    // `C:\tools\thing.bin\.exe` — which a writer of that directory can plant. Catches both halves:
    // treating the empty final component as
    // "no extension", and appending a raw string instead of replacing an extension.
    for n in [r"tools\thing.bin\", r"bin\tool\", "bin/tool/", r"C:\"] {
        let got = candidate(n);
        assert_eq!(
            got,
            vec![n.to_string()],
            "{n:?} must yield exactly one candidate: {got:?}"
        );
    }
}

#[skuld::test]
fn the_exe_rule_appends_to_the_name_as_written() {
    // `.exe` goes onto the name the caller wrote, unmodified: `tool.` -> `tool..exe` is the SAME
    // rule as `tool` -> `tool.exe`. Trimming the dot first would search every system and `PATH`
    // directory for `tool.exe`, a DIFFERENT file from the one named.
    assert_eq!(candidate("tool."), vec!["tool..exe"]);
    assert_eq!(candidate("tool "), vec!["tool .exe"]);
    assert_eq!(candidate("tool. "), vec!["tool. .exe"]);
    assert_eq!(candidate("..."), vec!["....exe"]);
    // `tool.exe.` does not END in `.exe`, so the allowlist does not match and the rule applies.
    assert_eq!(candidate("tool.exe."), vec!["tool.exe..exe"]);
    // LOCATED: `tool ` carries no extension, so it keeps the portable fallback.
    assert_eq!(candidate(r"bin\tool "), vec![r"bin\tool ", r"bin\tool .exe"]);
    // `tool.` carries an empty one (`Path::extension()` is `Some("")`), so it gets no fallback —
    // the same rule that gives `tools\thing.bin` exactly one candidate.
    assert_eq!(candidate(r"bin\tool."), vec![r"bin\tool."]);
    // The trailing space keeps the fallback wherever the component sits — including under a
    // dot-run directory, which is an ordinary interior component and changes nothing.
    assert_eq!(
        candidate(r"C:\dir\...\tool "),
        vec![r"C:\dir\...\tool ", r"C:\dir\...\tool .exe"]
    );
}

#[skuld::test]
fn a_prefix_only_located_name_never_grows_an_exe_candidate() {
    // Names whose final component the prefix swallows. A lookup refuses each of them before
    // `search` runs, so this pins the candidate rule alone; what reaches the rule through a lookup is
    // the test below.
    for n in [r"\\server\share", r"\\?\C:", r"\\?\UNC\server\share", r"\\.\pipe"] {
        let got = candidate(n);
        assert_eq!(got, vec![n.to_string()], "{n:?} must not grow a candidate: {got:?}");
    }
}

/// Mutant: `takes_the_exe_fallback` does not ask for a file name, so the rest `D:` grows `D:.exe`.
#[skuld::test]
fn the_rest_of_a_drive_relative_name_that_names_no_file_grows_no_exe_candidate() {
    // `C:D:` names a file, so a lookup does not refuse it, and `search` hands its rest to the
    // candidate rule. That rest names no file.
    for name in ["C:D:", "C:D:.", "C:D:.."] {
        assert!(refuse(OsStr::new(name)).is_ok(), "{name:?} is not refused");
        let path = parsed(name);
        let (_, rest) =
            drive_relative::drive_base(&path, Path::new(r"C:\base"), |_| unreachable!("on the base's drive")).unwrap();
        let got = located_filenames(rest);
        assert_eq!(got, vec![rest.to_owned()], "{name:?}");
    }
}

#[skuld::test]
fn a_located_name_that_names_no_file_grows_no_candidate() {
    // A `.`-terminated LOCATED name reads its final component as `.`, and appending there yields
    // `C:\t\..exe`: the plant the lookup's refusal exists to prevent, and the very file
    // `a_dot_terminated_name_never_invents_a_planted_sibling` drops on disk.
    for n in [
        r"C:\t\.",
        r"C:\t\..",
        r"a\.",
        "./.",
        r"\\server\share\.",
        r"\\.\pipe\.",
        r"C:\t\dir\",
    ] {
        assert_eq!(candidate(n), vec![n.to_string()], "{n:?}");
    }
}

#[skuld::test]
fn a_name_under_a_windows_prefix_is_still_a_filename() {
    // The negative control: only the PREFIX itself is not a filename. Everything below it is one,
    // with the ordinary candidate rule — including `\\.\pipe\x`, whose `x` IS a `Normal`
    // component on Windows.
    for (n, want) in [
        (
            r"\\server\share\tool",
            vec![r"\\server\share\tool", r"\\server\share\tool.exe"],
        ),
        (r"\\?\C:\tools\thing.bin", vec![r"\\?\C:\tools\thing.bin"]),
        (r"\\?\UNC\server\share\tool.exe", vec![r"\\?\UNC\server\share\tool.exe"]),
        (r"\\.\pipe\x", vec![r"\\.\pipe\x", r"\\.\pipe\x.exe"]),
    ] {
        assert!(refuse(OsStr::new(n)).is_ok(), "{n:?} names a file");
        let got = candidate(n);
        assert_eq!(got, want, "{n:?} -> {got:?}");
    }
}

// How a name names its file =====

/// `C:tool` has no separator, but a search would give it back from every directory: joining one onto it is
/// `C:tool`, which resolves through drive C's current directory.
#[skuld::test]
fn names_are_bare_relative_or_absolute() {
    for (name, want) in [
        ("tool", NameKind::Bare),
        ("\u{1f600}:x", NameKind::Bare),
        ("C:tool", NameKind::Relative),
        ("1:tool", NameKind::Relative),
        (r"C:D:\x", NameKind::Relative),
        (r"dir\tool", NameKind::Relative),
        ("dir/tool", NameKind::Relative),
        (r".\tool.exe", NameKind::Relative),
        (r"\tool.exe", NameKind::Relative),
        (r"\:x.exe", NameKind::Relative),
        (r"C:\t\tool.exe", NameKind::Absolute),
        // Win32 takes a digit as a drive.
        (r"1:\tool.exe", NameKind::Absolute),
        (r"\\srv\shr\tool.exe", NameKind::Absolute),
        (r"\\?\C:\t\tool.exe", NameKind::Absolute),
    ] {
        assert_eq!(name_kind(&parsed(name)), want, "{name:?}");
    }
}

/// Mutants: names are compared by case; the share is not compared; a path in the namespace `UNC` is on the
/// device `UNC`.
#[skuld::test]
fn device_paths_share_a_root_on_one_drive_share_or_device() {
    for (a, b, want) in [
        (r"\\.\C:\d", r"\\.\C:\d\sub\", true),
        (r"\\.\C:\d", r"\\.\c:\t.exe", true),
        (r"\\.\C:\d", r"\\.\D:\t.exe", false),
        (r"\\.\C:\d", r"\\.\t.exe", false),
        (r"\\.\dev\d", r"\\.\dev\t.exe", true),
        (r"\\.\UNC\s\h\d", r"\\.\UNC\s\h\d\sub\", true),
        (r"\\.\UNC\s\h\d", r"\\.\unc\S\H\t.exe", true),
        (r"\\.\UNC\s\h\d", r"\\.\UNC\s\t.exe", false),
        (r"\\.\UNC\s\h\d", r"\\.\UNC\r\h\t.exe", false),
        (r"\\.\UNC\s\h\d", r"\\.\UNC\t.exe", false),
        (r"\\.\UNC\s\h\d", r"\\.\t.exe", false),
    ] {
        assert_eq!(same_root(&parsed(a), &parsed(b)), want, "{a:?}, {b:?}");
    }
}

// The refusals =====

#[skuld::test]
fn a_program_with_no_stem_is_refused() {
    // A path whose final component is empty, `.` or `..` names a DIRECTORY, so it cannot name an
    // executable — and resolving it anyway is not merely futile, it invents names. `C:\t\.` grew
    // the candidate `C:\t\..exe`, a file in `C:\t` that the caller never wrote; a bare `.` grew
    // `..exe` and searched `PATH` for it. Refusing on the shape closes every such spelling at
    // once, where guarding one candidate rule at a time leaves the next one open.
    for n in [
        "",
        r"C:\t\thing.bin\",
        r"C:\t\dir\",
        "bin/",
        r"C:\t\.",
        r"C:\t\..",
        ".",
        "..",
        r"C:\",
        "C:",
        "C:.",
        "C:..",
    ] {
        assert_refused_on_shape(n, refuse(OsStr::new(n)));
    }
}

#[skuld::test]
fn a_prefix_only_located_name_is_refused_like_a_drive_root() {
    // A share, a volume or a device namespace is a ROOT, not a file — the same shape as `C:\`,
    // which was already refused while these were not. On Windows `Path::file_name()` is `None`
    // for every one of them (they parse as a prefix plus a root, with no `Normal` component).
    // Mutant: `share` is read as a filename, so `\\server\share.exe` is looked for.
    for n in [
        r"\\server\share",
        r"\\server\share\",
        "//server/share",
        r"\\?\C:",
        r"\\?\C:\",
        r"\\?\UNC\server\share",
        r"\\?\GLOBALROOT",
        r"\\.\pipe",
        r"\\",
        r"\\?\",
    ] {
        assert_refused_on_shape(n, refuse(OsStr::new(n)));
    }
}

/// Win32 reads a name starting with two separators as UNC. One that parses no share names no
/// local file, so it is refused rather than joined onto a base, which would load a file on the
/// base's own drive (`\\tool.exe` onto `C:\d` is `C:\tool.exe`).
#[skuld::test]
fn a_unc_shaped_name_with_no_share_is_refused() {
    for name in [
        r"\\tool.exe",
        "//tool.exe",
        r"\/tool.exe",
        r"/\tool.exe",
        // The root of the share `x.exe`, which names no file.
        r"\\srv\\x.exe",
        r"\\?\UNC\\x\t.exe",
        r"\\?\UNC\srv\\x.exe",
        r"\\?\Unc\\x\t.exe",
        r"\\.\UNC\\x\t.exe",
        r"\\.\unc\t.exe",
        r"\\.\UNC\srv\\t.exe",
        r"\\.\\UNC\t.exe",
        "//?/UNC//x/t.exe",
        "//?/UNC/t.exe",
        r"\\?/UNC\\x\t.exe",
    ] {
        match refuse(OsStr::new(name)) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{name:?}: {e}"),
            other => panic!("{name:?} must be refused, got {other:?}"),
        }
    }
}

/// A run of separators that Win32 collapses hides no server or share: such a name is admitted, as
/// `raw_executable()` admits the form Win32 completes it to.
///
/// Mutant: the server or the share of a normalised UNC path is read up to the next separator only.
#[skuld::test]
fn a_unc_name_with_doubled_separators_and_a_share_is_admitted() {
    for name in [
        r"\\srv\\shr\tool.exe",
        "//srv//shr/tool.exe",
        r"\\.\UNC\\srv\shr\tool.exe",
        r"\\.\UNC\srv\\shr\tool.exe",
        "//?/UNC//srv/shr/tool.exe",
        "//?/UNC/srv//shr/tool.exe",
    ] {
        let refused = refuse(OsStr::new(name));
        assert!(refused.is_ok(), "{name:?}: {refused:?}");
    }
}

fn assert_invalid_input<T: std::fmt::Debug>(name: &str, got: Result<T, Error>) {
    match got {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{name:?}: {e}"),
        other => panic!("{name:?} must be refused, got {other:?}"),
    }
}

/// `CreateProcessW` fails for each spelling (errors 2, 3, 53, 123 and 161, measured): after `\\?\` a `/`,
/// `.`, `..` or empty name is no separator and no step, so no disk could make the name load.
///
/// Mutant: a name that does not parse is searched as written.
#[skuld::test]
fn a_verbatim_name_no_launch_loads_is_refused() {
    for name in [
        r"\\?\C:/t/tool.exe",
        r"\\?\C:\t/tool.exe",
        r"\\?\C:\t\x\..\tool.exe",
        r"\\?\C:\t\.\tool.exe",
        r"\\?\C:\.",
        r"\\?\C:\t\\tool.exe",
        r"\\?\C:\\\t\tool.exe",
        r"\\?\UNC\srv\shr\\tool.exe",
        r"\\?\UNC\srv/shr\d\tool.exe",
        r"\\?\UNC/srv\tool.exe",
        r"\\?\ns/a",
        r"\\?\GLOBALROOT/Device/X/tool.exe",
    ] {
        assert_invalid_input(name, crate::lookup::classify(OsStr::new(name)));
    }
}

/// `\\.\.\x.exe` and `\\.\d\..\x.exe` are the device `x.exe`, and `\\.\UNC\.\s\x.exe` is the share
/// `\\s\x.exe`: Win32 applies the `.` and `..` before it reads either, so none names a file.
///
/// Mutants: the name after `UNC` is not read as Win32 completes it; the name is judged only as written.
#[skuld::test]
fn a_device_name_that_completes_to_no_file_is_refused() {
    for name in [
        r"\\.\.\x.exe",
        r"\\.\..\x.exe",
        r"\\.\UNC\.\s\x.exe",
        r"\\.\UNC\s\h\..\x.exe",
        r"\\.\x\..\UNC\s\h",
        r"\\.\d\..\x.exe",
        r"\\s\\h\..\x.exe",
    ] {
        assert_invalid_input(name, crate::lookup::classify(OsStr::new(name)));
    }
}

/// One empty name right after the prefix or a local volume's root loads (measured), so it is no refusal.
#[skuld::test]
fn a_verbatim_name_with_one_empty_name_at_its_root_is_admitted() {
    for name in [
        r"\\?\C:\\t\tool.exe",
        r"\\?\\C:\t\tool.exe",
        r"\\?\\C:\\t\tool.exe",
        r"\\?\\UNC\s\h\tool.exe",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\\t\tool.exe",
        r"\\?\GLOBAL\C:\\t\tool.exe",
        r"\\?\GLOBALROOT\Device\X\\t\tool.exe",
    ] {
        assert_eq!(
            crate::lookup::classify(OsStr::new(name)).unwrap(),
            NameKind::Absolute,
            "{name:?}"
        );
    }
}

/// Names that end in a dot or a space.
pub(in crate::lookup::windows) const TRAILING_DOT_OR_SPACE_NAMES: &[&str] = &[
    "...",
    "....",
    ". ",
    " .",
    ".. ",
    "   ",
    "tool.",
    "tool ",
    r"C:\t\...",
    r"C:\t\. ",
    r"C:\t\dir\.. ",
];

/// Win32's trimming is not modelled: it describes a path STRING entering an API, and Microsoft's own rule
/// concedes such a file CAN be created.
#[skuld::test]
fn a_trailing_dot_or_space_is_an_ordinary_name() {
    for n in TRAILING_DOT_OR_SPACE_NAMES {
        assert!(refuse(OsStr::new(n)).is_ok(), "{n:?} names a file");
    }
}

/// The typed error `E` that an `io::Error` in the chain of `error` holds.
pub(in crate::lookup::windows) fn held<E: std::error::Error + Copy + 'static>(error: &Error) -> Option<E> {
    let mut layer: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = layer {
        let inner = e.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref());
        if let Some(found) = inner.and_then(|inner| inner.downcast_ref::<E>()) {
            return Some(*found);
        }
        layer = e.source();
    }
    None
}

/// Mutant: the parse error is formatted into the message alone.
#[skuld::test]
fn a_name_that_does_not_parse_holds_the_parse_error_as_its_source() {
    for (name, want) in [
        (r"\\?\C:/t/tool.exe", windows::ParseError::SlashInVerbatim),
        (r"\\?\C:\t\\tool.exe", windows::ParseError::DotOrEmptyNameInVerbatim),
    ] {
        let refused = refuse(OsStr::new(name)).unwrap_err();
        assert_eq!(held(&refused), Some(want), "{name:?}: {refused:?}");
        assert!(!refused.to_string().contains(&want.to_string()), "{name:?}: {refused}");
    }
}

// The elevated image allowlist =====

/// A verbatim name that does not parse is refused for that, whatever its extension.
///
/// Mutant: it is refused as a name with no loadable extension.
#[skuld::test]
fn an_image_that_does_not_parse_is_refused_for_that() {
    for name in [
        r"\\?\C:\tools\\setup.exe",
        r"\\?\C:\tools\.\setup.exe",
        r"\\?\C:\a\..\setup.exe",
        r"\\?\C:/tools/setup.exe",
        r"\\?\C:/tools/setup",
    ] {
        let refused = reject_unloadable_image(Path::new(name)).unwrap_err();
        assert!(!refused.to_string().contains("PATHEXT"), "{name:?}: {refused}");
        assert!(held::<windows::ParseError>(&refused).is_some(), "{name:?}: {refused:?}");
        assert_invalid_input(name, Err::<(), _>(refused));
    }
}

/// The allowlist itself; see [`reject_unloadable_image`]'s doc for why only the name can be gated.
#[skuld::test]
fn an_image_without_a_loadable_extension_is_refused() {
    for n in [
        r"C:\dir\tool",
        r"C:\dir\tool.bat",
        r"C:\dir\tool.cmd",
        r"C:\dir\tool.exe.bat",
        r"C:\dir\tool.exe.",
        r"C:\dir\tool.bin",
    ] {
        assert!(
            reject_unloadable_image(Path::new(n)).is_err(),
            "{n:?} is not a loadable image name and must be refused"
        );
    }
}

/// An allowlist refuses every other registered association by construction; a denylist of script
/// extensions would let these through.
#[skuld::test]
fn the_elevated_allowlist_also_refuses_the_wider_association_surface() {
    for n in [
        r"C:\dir\shortcut.lnk",
        r"C:\dir\script.vbs",
        r"C:\dir\script.ps1",
        r"C:\dir\script.js",
        r"C:\dir\page.hta",
        r"C:\dir\installer.msi",
    ] {
        assert!(
            reject_unloadable_image(Path::new(n)).is_err(),
            "{n:?} is a shell association, not a loadable image, and must be refused"
        );
    }
}

/// Negative control, case-insensitive. `.com` because `more.com`/`chcp.com`/`tree.com` ship in
/// System32 as ordinary PEs.
#[skuld::test]
fn a_loadable_image_name_is_accepted() {
    for n in [
        r"C:\dir\tool.exe",
        r"C:\dir\TOOL.EXE",
        r"C:\dir\Tool.Exe",
        r"C:\dir\more.com",
        r"C:\dir\MORE.COM",
        r"C:\dir\tool.bat.exe",
    ] {
        assert!(
            reject_unloadable_image(Path::new(n)).is_ok(),
            "{n:?} is a loadable image name and must be accepted"
        );
    }
}

/// Mutant: the whole string's suffix is tested, which accepts a share root whose share is named `*.exe`.
#[skuld::test]
fn a_prefix_ending_in_exe_is_not_an_image_name() {
    for n in [r"\\server\share.exe", r"\\?\UNC\server\share.com"] {
        assert!(
            reject_unloadable_image(Path::new(n)).is_err(),
            "{n:?} names no file and must be refused"
        );
    }
}
