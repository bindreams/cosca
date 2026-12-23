use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

use super::{is_verbatim_spelling, parts, Anchor, Drive, OsStr, OsString, ParseError, Path, PathBuf};
use crate::{Component, PurePath};

fn p(s: &str) -> PathBuf {
    PathBuf::parse(s).unwrap_or_else(|e| panic!("{s:?} does not parse: {e}"))
}

fn components(s: &str) -> Vec<Component<'static, OsStr>> {
    // Leaked so the components outlive the parsed path; test-only.
    let path: &'static PathBuf = Box::leak(Box::new(p(s)));
    path.components().collect()
}

fn n(s: &str) -> Component<'_, OsStr> {
    Component::Normal(OsStr::new(s))
}

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

fn drive(c: char) -> Drive {
    Drive(u16::try_from(u32::from(c)).unwrap())
}

/// A path from UTF-16 units, possibly ill-formed.
fn wide(units: &[u16]) -> PathBuf {
    PathBuf::from_wide(units).unwrap()
}

/// `C:\` followed by `rest`, as UTF-16 units.
fn c_root_then(rest: &[u16]) -> Vec<u16> {
    let mut units: Vec<u16> = r"C:\".encode_utf16().collect();
    units.extend_from_slice(rest);
    units
}

// Parsing =============================================================================================================

/// A verbatim spelling parses to the plain path it names, with the prefix gone from storage.
///
/// Mutant: the `\\?\` prefix is kept, so `\\?\C:\x` is a device path unequal to `C:\x`.
#[skuld::test]
fn verbatim_input_parses_without_its_prefix() {
    assert_eq!(p(r"\\?\C:\x"), p(r"C:\x"));
    assert_eq!(p(r"\\?\C:\x").to_str(), Some(r"C:\x"));
    assert_eq!(p(r"\\?\UNC\s\h\x"), p(r"\\s\h\x"));
    assert_eq!(p(r"\\?\UNC\s\h\x").to_str(), Some(r"\\s\h\x"));
    assert_eq!(
        p(r"\\?\UNC\s\h\x").anchor(),
        Anchor::Unc {
            server: os("s"),
            share: os("h")
        }
    );
    assert_eq!(p(r"\\?\C:foo").anchor(), Anchor::Device { name: os("C:foo") });
    assert_eq!(p(r"\\?\C:foo"), p(r"\\.\C:foo"));
}

/// `UNC` after `\\?\` is a keyword the object manager matches in any case.
///
/// Mutant: only `UNC` in upper case is a UNC path; `unc` is a device named `unc`.
#[skuld::test]
fn verbatim_unc_keyword_ignores_case() {
    assert_eq!(p(r"\\?\unc\s\h"), p(r"\\s\h"));
    assert_eq!(
        p(r"\\?\Unc\s\h\x").anchor(),
        Anchor::Unc {
            server: os("s"),
            share: os("h")
        }
    );
}

/// Under `\\?\` a `/` is not a separator, and no Microsoft filesystem takes it in a name, so the
/// parse refuses it. Without the exact prefix, `/` is a separator again.
///
/// Mutant: the verbatim rest is split on `/` too.
#[skuld::test]
fn verbatim_input_with_a_slash_is_refused() {
    for input in [r"\\?\C:\a/b", r"\\?\C:/a", r"\\?\UNC\s\h/x", r"\\?\d/x", r"\\?\/"] {
        assert_eq!(PathBuf::parse(input), Err(ParseError::SlashInVerbatim), "{input:?}");
    }
    assert_eq!(p(r"\\?/C:/x").anchor(), Anchor::Device { name: os("C:") });
    assert_eq!(p(r"//?/C:/x").anchor(), Anchor::Device { name: os("C:") });
}

/// A verbatim UNC server named `.` or `?` would read back as a device path, so it is refused.
///
/// Mutant: `\\?\UNC\.\h` is stored as `\\.\h`, a device named `h`.
#[skuld::test]
fn verbatim_unc_server_with_no_plain_spelling_is_refused() {
    for input in [r"\\?\UNC\.\h", r"\\?\UNC\?\h\x", r"\\?\UNC\.", r"\\?\UNC\?"] {
        assert_eq!(
            PathBuf::parse(input),
            Err(ParseError::UnspellableUncServer),
            "{input:?}"
        );
    }
    assert_eq!(p(r"\\?\UNC\.x\h"), p(r"\\.x\h"));
    assert_eq!(
        p(r"\\?\UNC\..\h").anchor(),
        Anchor::Unc {
            server: os(".."),
            share: os("h")
        }
    );
}

/// Under `\\?\` a `.`, `..` or empty name is a name; in the plain spelling Win32 would apply it.
/// So the parse refuses one wherever the plain spelling would have Win32 apply it: in the
/// components, and before a device name or a share. A trailing separator, and a share `.` or `..`
/// right after the server, read the same either way.
///
/// Mutant: the parse keeps `\\?\C:\a\..\b` as `C:\a\..\b`, which Win32 reads as `C:\b`.
#[skuld::test]
fn verbatim_dot_or_empty_name_is_refused() {
    for input in [
        r"\\?\C:\a\..\b",
        r"\\?\C:\.",
        r"\\?\C:\a\.",
        r"\\?\C:\a\\b",
        r"\\?\C:\\\",
        r"\\?\C:\\\x",
        r"\\?\C:\\.",
        r"\\?\C:\\x\\y",
        r"\\?\.\x",
        r"\\?\..\x",
        r"\\?\.",
        r"\\?\\\x",
        r"\\?\\",
        r"\\?\\\",
        r"\\?\\.\x",
        r"\\?\x\..",
        r"\\?\Volume{0}\\\x",
        r"\\?\Volume{0}\\a\\x",
        r"\\?\GLOBALROOT\Device\X\\a\\x",
        r"\\?\Volume{0}\\.\x",
        r"\\?\UNC\s\\h",
        r"\\?\UNC\s\\",
        r"\\?\UNC\s\h\..",
        r"\\?\UNC\s\h\\x",
    ] {
        assert_eq!(
            PathBuf::parse(input),
            Err(ParseError::DotOrEmptyNameInVerbatim),
            "{input:?}"
        );
    }
    for (input, plain) in [
        (r"\\?\C:\a\", r"C:\a\"),
        (r"\\?\C:\a..\...", r"C:\a..\..."),
        (r"\\?\x\", r"\\.\x\"),
        (r"\\?\", r"\\.\"),
        (r"\\?\UNC\s\", r"\\s\"),
        (r"\\?\UNC\s\.\x", r"\\s\.\x"),
        (r"\\?\UNC\s\..", r"\\s\.."),
    ] {
        assert_eq!(p(input).to_str(), Some(plain), "{input:?}");
    }
}

/// One empty name right after the prefix, or right after a drive's root, is admitted, and in a device path
/// one after the device name: a file opens through it at a local volume's root
/// (`one_empty_name_at_a_verbatim_root_opens_the_file`). The one before a device name, `UNC` or a drive is
/// dropped with the prefix; the other one stays.
///
/// Mutants: the parse refuses either; a device path has its one empty name only right after its first name.
#[skuld::test]
fn one_empty_name_at_a_verbatim_root_is_admitted() {
    for (input, plain) in [
        (r"\\?\C:\\", r"C:\\"),
        (r"\\?\C:\\a\x", r"C:\\a\x"),
        (r"\\?\\C:\a\x", r"C:\a\x"),
        (r"\\?\\C:\\a\x", r"C:\\a\x"),
        (r"\\?\\UNC\s\h\x", r"\\s\h\x"),
        (r"\\?\\x", r"\\.\x"),
        (r"\\?\Volume{0}\\a\x", r"\\.\Volume{0}\\a\x"),
        (r"\\?\\Volume{0}\\a\x", r"\\.\Volume{0}\\a\x"),
        (r"\\?\Volume{0}\\a\", r"\\.\Volume{0}\\a\"),
        (r"\\?\GLOBAL\C:\\a\x", r"\\.\GLOBAL\C:\\a\x"),
        (r"\\?\GLOBALROOT\Device\X\\a\x", r"\\.\GLOBALROOT\Device\X\\a\x"),
    ] {
        let parsed = PathBuf::parse(input).unwrap_or_else(|e| panic!("{input:?} refused: {e}"));
        assert_eq!(parsed.to_str(), Some(plain), "{input:?}");
    }
}

/// For every small rest without `/`, `\\?\` and that rest is the plain drive path it spells, the
/// UNC path `\\` and what follows `UNC\`, or else the device path `\\.\` and that rest. A UNC
/// server `.` or `?` is refused, and so is a plain spelling that `lexically_normal` would change:
/// Win32 would apply its `.`, `..` or empty name.
///
/// Mutant: a separator counts as a verbatim drive's unit, so `\\?\\:\` is stored as the rooted
/// `\:\`.
#[skuld::test]
fn verbatim_parses_like_its_plain_spelling() {
    for rest in small_paths() {
        if rest.contains('/') {
            continue;
        }
        let input = format!(r"\\?\{rest}");
        let parsed = PathBuf::parse(input.as_str());
        // One empty name is admitted right after the prefix.
        let rest = match rest.strip_prefix('\\') {
            Some(tail) if !tail.is_empty() && !tail.starts_with('\\') => tail.to_owned(),
            _ => rest,
        };
        let want = if let Some(unc) = rest.strip_prefix(r"UNC\") {
            if matches!(unc.split('\\').next(), Some("." | "?")) {
                assert_eq!(parsed, Err(ParseError::UnspellableUncServer), "{input:?}");
                continue;
            }
            let plain = p(&format!(r"\\{unc}"));
            assert!(matches!(plain.anchor(), Anchor::Unc { .. }), "{input:?}");
            plain
        } else {
            // A rest that is itself verbatim may not parse; it is a device name then.
            match PathBuf::parse(rest.as_str()) {
                Ok(plain) if matches!(plain.anchor(), Anchor::Drive { rooted: true, .. }) => plain,
                _ => p(&format!(r"\\.\{rest}")),
            }
        };
        // And one right after a drive's root, or in a device path after the device name.
        let mut judged = want.to_str().unwrap().to_owned();
        match want.anchor() {
            Anchor::Drive { .. } => judged = judged.replacen(r":\\", r":\", 1),
            Anchor::Device { .. } => judged = without_one_empty_name(&judged),
            _ => {}
        }
        if p(&judged).lexically_normal().to_str() != Some(judged.as_str()) {
            assert_eq!(parsed, Err(ParseError::DotOrEmptyNameInVerbatim), "{input:?}");
            continue;
        }
        let verbatim = parsed.unwrap_or_else(|e| panic!("{input:?} refused: {e}"));
        assert_eq!(verbatim, want, "{input:?}");
        assert!(!is_verbatim_spelling(verbatim.as_os_str()), "{input:?} kept its prefix");
    }
}

/// The verbatim cases the small sweep cannot reach: `UNC` with no separator is a device, `UNC\`
/// alone the UNC path with an empty server, and a drive or a UNC server and share may be any unit,
/// non-ASCII or a lone surrogate.
///
/// Mutant: a drive is only an ASCII unit, so `\\?\é:\x` is the device `é:`.
#[skuld::test]
fn verbatim_unc_and_non_ascii_rests() {
    assert_eq!(p(r"\\?\UNC").anchor(), Anchor::Device { name: os("UNC") });
    let empty = p(r"\\?\UNC\");
    assert_eq!(empty.to_str(), Some(r"\\"));
    assert_eq!(
        empty.anchor(),
        Anchor::Unc {
            server: os(""),
            share: os("")
        }
    );
    assert_eq!(p(r"\\?\é:\x"), p(r"é:\x"));
    assert_eq!(p(r"\\?\é:\x").drive(), Some(drive('é')));

    let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let (high, low) = (OsString::from_wide(&[0xD800]), OsString::from_wide(&[0xDC00]));
    let unc = wide(
        &[
            units(r"\\?\UNC\"),
            vec![0xD800],
            units(r"\"),
            vec![0xDC00],
            units(r"\x"),
        ]
        .concat(),
    );
    let plain = wide(&[units(r"\\"), vec![0xD800], units(r"\"), vec![0xDC00], units(r"\x")].concat());
    assert_eq!(unc, plain);
    assert_eq!(
        unc.anchor(),
        Anchor::Unc {
            server: &high,
            share: &low
        }
    );
    let lone_drive = wide(&[units(r"\\?\"), vec![0xD800], units(r":\x")].concat());
    assert_eq!(lone_drive, wide(&[vec![0xD800], units(r":\x")].concat()));
    assert_eq!(lone_drive.drive(), Some(Drive(0xD800)));
}

/// Only the exact four units `\\?\` are the verbatim spelling.
///
/// Mutant: any two separators, `?` and a separator count.
#[skuld::test]
fn verbatim_spelling_is_the_exact_prefix() {
    assert!(is_verbatim_spelling(os(r"\\?\C:\x")));
    assert!(is_verbatim_spelling(os(r"\\?\")));
    for plain in [r"//?/C:/x", r"\\?/x", r"/\?\x", r"\\.\x", r"\\?", r"C:\x", ""] {
        assert!(!is_verbatim_spelling(os(plain)), "{plain:?}");
    }
}

/// Every small path parses, unless it is verbatim with a `/`; it is stored as written unless
/// verbatim; its stored spelling parses back to itself; and its anchor and components spell it
/// back, up to separator choice.
///
/// Mutant: the components drop `.` and empty names, as std's do.
#[skuld::test]
fn parse_and_spell_round_trip() {
    for (input, parsed) in parsed_grid(&small_paths()) {
        if !input.starts_with(r"\\?\") {
            assert_eq!(parsed.to_str(), Some(input), "{input:?} was rewritten");
        }
        let again = PathBuf::parse(parsed.as_os_str()).unwrap();
        assert_eq!(again.to_str(), parsed.to_str(), "{input:?} does not reparse to itself");
        assert_eq!(spell(&parsed), parsed.to_str().unwrap().replace('/', "\\"), "{input:?}");
    }
}

/// The anchor's text as written, then each component after a `\`, with every separator `\`.
fn spell(path: &Path) -> String {
    let text = path.to_str().unwrap();
    let mut out = text[..head_len(path)].replace('/', "\\");
    if has_root_separator(path) {
        out.push('\\');
    }
    for (i, c) in path.components().enumerate() {
        if i > 0 {
            out.push('\\');
        }
        out.push_str(match c {
            Component::CurDir => ".",
            Component::ParentDir => "..",
            Component::Empty => "",
            Component::Normal(name) => name.to_str().unwrap(),
        });
    }
    out
}

/// The parse error says what was refused and why.
///
/// Mutant: the message is empty.
#[skuld::test]
fn parse_error_messages_name_the_spelling() {
    assert!(ParseError::SlashInVerbatim.to_string().contains(r"\\?\"));
    assert!(ParseError::UnspellableUncServer.to_string().contains("server"));
    assert!(ParseError::DotOrEmptyNameInVerbatim.to_string().contains("`..`"));
}

// Anchors =============================================================================================================

/// The anchor follows Win32's path types: two separators then `.` or `?` and a separator is a
/// device, other double separators are UNC, a drive is any one UTF-16 unit and `:`.
///
/// Mutant: a drive is only an ASCII letter, so `1:a` and `é:a` are relative.
#[skuld::test]
fn anchors_follow_win32_path_types() {
    let cases: &[(&str, Anchor<'_>)] = &[
        ("", Anchor::None),
        ("a", Anchor::None),
        (r"a\b", Anchor::None),
        (r"\a", Anchor::Rooted),
        ("/a", Anchor::Rooted),
        (r"\:a", Anchor::Rooted),
        (
            "C:a",
            Anchor::Drive {
                drive: drive('C'),
                rooted: false,
            },
        ),
        (
            "C:",
            Anchor::Drive {
                drive: drive('C'),
                rooted: false,
            },
        ),
        (
            r"C:\a",
            Anchor::Drive {
                drive: drive('C'),
                rooted: true,
            },
        ),
        (
            "c:/",
            Anchor::Drive {
                drive: drive('c'),
                rooted: true,
            },
        ),
        (
            "1:a",
            Anchor::Drive {
                drive: drive('1'),
                rooted: false,
            },
        ),
        (
            "é:a",
            Anchor::Drive {
                drive: drive('é'),
                rooted: false,
            },
        ),
        (
            "::a",
            Anchor::Drive {
                drive: drive(':'),
                rooted: false,
            },
        ),
        ("\u{1D538}:a", Anchor::None),
        (
            r"\\s\h\x",
            Anchor::Unc {
                server: os("s"),
                share: os("h"),
            },
        ),
        (
            "//s/h",
            Anchor::Unc {
                server: os("s"),
                share: os("h"),
            },
        ),
        (
            r"\\s",
            Anchor::Unc {
                server: os("s"),
                share: os(""),
            },
        ),
        (
            r"\\s\",
            Anchor::Unc {
                server: os("s"),
                share: os(""),
            },
        ),
        (
            r"\\",
            Anchor::Unc {
                server: os(""),
                share: os(""),
            },
        ),
        (
            r"\\\h",
            Anchor::Unc {
                server: os(""),
                share: os("h"),
            },
        ),
        (
            r"\\.x\h",
            Anchor::Unc {
                server: os(".x"),
                share: os("h"),
            },
        ),
        (
            r"\\..\h",
            Anchor::Unc {
                server: os(".."),
                share: os("h"),
            },
        ),
        (r"\\.\d\x", Anchor::Device { name: os("d") }),
        (r"//./d", Anchor::Device { name: os("d") }),
        (r"\\?/d", Anchor::Device { name: os("d") }),
        (r"\\.\", Anchor::Device { name: os("") }),
        (r"\\.", Anchor::Device { name: os("") }),
        (r"\\?", Anchor::Device { name: os("") }),
    ];
    for (input, anchor) in cases {
        assert_eq!(p(input).anchor(), *anchor, "{input:?}");
    }
}

/// As Win32 reads them (`RtlDosPathNameToNtPathName_U`), empty names, `.` and `..` between `\\.\`
/// and a device name are skipped, and so are they between `\\server\` and a share that does not
/// directly follow it. A share that does is taken as written, `.` included. The skipped text
/// belongs to the anchor.
///
/// Mutant: the empty name after `\\s\` is read as the share, so `\\s\\h` has an empty share.
#[skuld::test]
fn parsing_skips_what_win32_skips_before_a_share_or_device_name() {
    let unc = |server, share| Anchor::Unc {
        server: os(server),
        share: os(share),
    };
    let device = |name| Anchor::Device { name: os(name) };
    let cases = [
        (r"\\s\\h\x", unc("s", "h"), vec![n("x")]),
        (r"\\s\\\h\x", unc("s", "h"), vec![n("x")]),
        ("//s//h/x", unc("s", "h"), vec![n("x")]),
        (r"\\s\\h", unc("s", "h"), vec![]),
        (r"\\\\s\h", unc("", "s"), vec![n("h")]),
        (r"\\s\\", unc("s", ""), vec![]),
        (r"\\s\.\h", unc("s", "."), vec![n("h")]),
        (r"\\s\..\h", unc("s", ".."), vec![n("h")]),
        (r"\\s\\.\h", unc("s", "h"), vec![]),
        (r"\\s\\..\h\x", unc("s", "h"), vec![n("x")]),
        (r"\\s\\.", unc("s", ""), vec![]),
        (r"\\s\\h\..\x", unc("s", "h"), vec![Component::ParentDir, n("x")]),
        (r"\\.\\x", device("x"), vec![]),
        (r"\\.\.\x", device("x"), vec![]),
        (r"\\.\..\x\y", device("x"), vec![n("y")]),
        (r"\\.\.\..\\x\", device("x"), vec![]),
        (r"\\?/./x", device("x"), vec![]),
        (r"\\.\.", device(""), vec![]),
        (r"\\.\..", device(""), vec![]),
        (r"\\.\\", device(""), vec![]),
        (r"\\.\d\..\x", device("d"), vec![Component::ParentDir, n("x")]),
    ];
    for (input, anchor, want) in cases {
        assert_eq!(p(input).anchor(), anchor, "{input:?}");
        assert_eq!(components(input), want, "{input:?}");
    }
}

/// A drive's unit is any UTF-16 unit, a lone surrogate included.
///
/// Mutant: the drive is read from the first byte, not the first unit.
#[skuld::test]
fn a_drive_is_one_utf16_unit() {
    let path = wide(&[0xD800, u16::from(b':'), u16::from(b'x')]);
    assert_eq!(path.drive(), Some(Drive(0xD800)));
    assert_eq!(p(r"é:\x").drive().map(Drive::unit), Some(0xE9));
    assert_eq!(p(r"\\s\h").drive(), None);
}

/// The shape predicates partition the anchors: none or rooted need a current directory, a
/// drive without a root needs that drive's, and the rest are fully qualified.
///
/// Mutant: a rooted path counts as fully qualified.
#[skuld::test]
fn shape_predicates_follow_the_anchor() {
    // (input, fully qualified, drive-relative, rooted)
    let cases = [
        ("a", false, false, false),
        (r"\a", false, false, true),
        ("C:a", false, true, false),
        (r"C:\a", true, false, false),
        (r"\\s\h", true, false, false),
        (r"\\s", false, false, false),
        (r"\\.\d", true, false, false),
        ("", false, false, false),
    ];
    for (input, qualified, drive_relative, rooted) in cases {
        let path = p(input);
        assert_eq!(path.is_fully_qualified(), qualified, "{input:?}");
        assert_eq!(path.is_absolute(), qualified, "{input:?}");
        assert_eq!(path.is_drive_relative(), drive_relative, "{input:?}");
        assert_eq!(path.is_rooted(), rooted, "{input:?}");
    }
}

/// A UNC path needs a non-empty server and share, and a device path more than `\\.` or `\\?`
/// alone: otherwise it is not fully qualified. A device path with no name (`\\.\`) is, as
/// `RtlDetermineDosPathNameType_U` reports it a local device path and not the root local device.
///
/// Mutant: any UNC anchor, or a bare `\\.` or `\\?`, counts as fully qualified.
#[skuld::test]
fn an_incomplete_unc_or_device_is_not_fully_qualified() {
    let cases = [
        (r"\\s", false),
        (r"\\s\", false),
        (r"\\", false),
        (r"\\\", false),
        (r"\\\h", false),
        (r"\\s\\", false),
        (r"\\.", false),
        (r"\\?", false),
        (r"\\s\h", true),
        (r"\\s\h\", true),
        (r"\\s\h\x", true),
        (r"\\s\\h", true),
        (r"\\s\\\h\x", true),
        (r"\\.\", true),
        (r"\\.\\", true),
        (r"\\.\..", true),
        (r"\\.\d", true),
        (r"\\?/", true),
    ];
    for (input, qualified) in cases {
        let path = p(input);
        assert_eq!(path.is_fully_qualified(), qualified, "{input:?}");
        assert_eq!(path.is_absolute(), qualified, "{input:?}");
    }
}

/// A bare name has no separator and no drive.
///
/// Mutant: a drive-relative `C:tool` counts as bare, though no directory can be joined to it.
#[skuld::test]
fn a_bare_name_has_no_separator_or_drive() {
    for bare in ["tool", ".", "..", "a b", "a.exe"] {
        assert!(p(bare).is_bare_name(), "{bare:?}");
    }
    for located in [r"a\b", "a/b", "C:tool", "C:", r"\tool", "", r"\\s\h"] {
        assert!(!p(located).is_bare_name(), "{located:?}");
    }
}

/// A path ends in a separator when its last character is `\` or `/`, an anchor included.
///
/// Mutant: only `\` counts, or a `.` or `..` last component is read as ending in one.
#[skuld::test]
fn a_path_ends_in_a_separator_when_its_last_character_is_one() {
    for yes in [r"a\", "a/", r"a\\", r"C:\", r"\\s\h\", r"a\.\"] {
        assert!(p(yes).ends_in_separator(), "{yes:?}");
    }
    for no in ["", "a", r"a\.", r"a\..", r"\a", "C:", "C:a"] {
        assert!(!p(no).ends_in_separator(), "{no:?}");
    }
}

/// `as_unc` views a UNC path's server, share and the rooted path within the share, from the last
/// of the separators after the share, as Win32 collapses them.
///
/// Mutant: `rest` starts after the first separator, so `\\s\h\a` has the rest `a`.
#[skuld::test]
fn as_unc_views_server_share_and_rest() {
    let cases = [
        (r"\\s\h\a\\b", "s", "h", r"\a\\b"),
        (r"\\s\\h\x", "s", "h", r"\x"),
        (r"\\s\h\\x", "s", "h", r"\x"),
        (r"\\s\h\\\?\x", "s", "h", r"\?\x"),
        (r"\\s\h\C:x", "s", "h", r"\C:x"),
        (r"\\s\h\", "s", "h", r"\"),
        (r"\\s\h", "s", "h", ""),
        (r"\\s", "s", "", ""),
    ];
    for (input, server, share, rest) in cases {
        let path = p(input);
        let unc = path.as_unc().unwrap();
        assert_eq!(
            (unc.server, unc.share, unc.rest.as_os_str()),
            (os(server), os(share), os(rest)),
            "{input:?}"
        );
    }
    assert!(p(r"\\.\d\x").as_unc().is_none());
    assert!(p(r"C:\x").as_unc().is_none());
}

/// For every small UNC path, the rest is empty or rooted, never a verbatim spelling, and holds the
/// path's components without the empty names Win32 collapses after the share.
///
/// Mutant: `rest` keeps every separator after the share, so `\\s\h\\\?\x` has the verbatim rest
/// `\\?\x`.
#[skuld::test]
fn a_unc_rest_is_the_rooted_path_within_the_share() {
    let mut inputs = small_paths();
    inputs.extend(
        paths_over(&["a", ".", "?", "\\", "/"], 5)
            .iter()
            .map(|s| format!(r"\\s\h{s}")),
    );
    for (input, path) in parsed_grid(&inputs) {
        let Some(unc) = path.as_unc() else {
            continue;
        };
        let rest = unc.rest;
        assert!(
            rest.as_os_str().as_wtf8().is_empty() || rest.is_rooted(),
            "{input:?} has the rest {rest:?}"
        );
        assert!(
            !is_verbatim_spelling(rest.as_os_str()),
            "{input:?} has the rest {rest:?}"
        );
        let want: Vec<_> = path.components().skip_while(|c| *c == Component::Empty).collect();
        let got: Vec<_> = rest.components().collect();
        assert_eq!(got, want, "{input:?} has the rest {rest:?}");
    }
}

// Components ==========================================================================================================

/// `.` and repeated or trailing separators stay components, after any anchor.
///
/// Mutant: std's parser, which drops `.` and empty names.
#[skuld::test]
fn windows_components_are_faithful() {
    assert_eq!(components(r"a\.\b"), [n("a"), Component::CurDir, n("b")]);
    assert_eq!(
        components(r"a\\b/"),
        [n("a"), Component::Empty, n("b"), Component::Empty]
    );
    assert_eq!(components(r"C:\\a"), [Component::Empty, n("a")]);
    assert_eq!(components(r"C:a\.."), [n("a"), Component::ParentDir]);
    assert_eq!(components(r"\\s\h\x\"), [n("x"), Component::Empty]);
    assert_eq!(components(r"\\.\d\x"), [n("x")]);
}

/// An anchor alone has no components, with or without its root.
///
/// Mutant: the root separator splits off an `Empty` component.
#[skuld::test]
fn an_anchor_alone_has_no_components() {
    for anchor in [
        "", r"\", "C:", r"C:\", r"\\s", r"\\s\h", r"\\s\h\", r"\\.\d", r"\\.\d\", r"\\.",
    ] {
        assert_eq!(components(anchor), [], "{anchor:?}");
    }
}

/// Components read from the back are the same components.
///
/// Mutant: `next_back` returns the front piece.
#[skuld::test]
fn components_reverse() {
    let path = p(r"C:\a\\b\");
    let back: Vec<_> = path.components().rev().collect();
    assert_eq!(back, [Component::Empty, n("b"), Component::Empty, n("a")]);
}

// Equality and order ==================================================================================================

/// `/` and `\` are one separator, in the anchor and between components.
///
/// Mutant: only `\` separates, so `C:/a/b` is the drive-relative name `/a/b`.
#[skuld::test]
fn slash_and_backslash_are_one_separator() {
    assert_eq!(p("C:/a/b"), p(r"C:\a\b"));
    assert_eq!(components("C:/a/b"), components(r"C:\a\b"));
    assert_eq!(p("//s/h/x"), p(r"\\s\h\x"));
    assert_eq!(p(r"a/b\c"), p(r"a\b/c"));
    let state = RandomState::new();
    assert_eq!(state.hash_one(p("C:/a/b")), state.hash_one(p(r"C:\a\b")));
}

/// Spellings that name one file on Windows stay unequal and keep their components; only
/// `lexically_normal` merges `.` and repeated separators.
///
/// Mutant: equality compares the `lexically_normal()` forms.
#[skuld::test]
fn spellings_that_name_one_file_stay_unequal() {
    let plain = p(r"C:\a\b");
    for other in [r"C:\a\.\b", r"C:\a\\b", r"C:\a\b\"] {
        assert_ne!(p(other), plain, "{other:?}");
        assert_ne!(components(other), components(r"C:\a\b"), "{other:?}");
    }
    assert_eq!(p(r"C:\a\.\b").lexically_normal(), plain);
    assert_eq!(p(r"C:\a\\b").lexically_normal(), plain);
    assert_ne!(p(r"\\s\h"), p(r"\\s\h\"));
    assert_ne!(p(r"\\s"), p(r"\\s\"));
}

/// Case is exact, the drive letter included.
///
/// Mutant: equality folds case.
#[skuld::test]
fn drive_letters_compare_exactly() {
    assert_ne!(p(r"c:\x"), p(r"C:\x"));
    assert_ne!(p(r"C:\X"), p(r"C:\x"));
    assert_ne!(p(r"\\S\h"), p(r"\\s\h"));
}

/// `cmp` is `Equal` exactly when `==` holds, swapping the operands reverses it, and equal paths
/// hash equal.
///
/// Mutant: `cmp` compares only the anchor and components, so `\\s` equals `\\s\`.
#[skuld::test]
fn order_agrees_with_equality() {
    let all: Vec<PathBuf> = parsed_grid(&small_paths_up_to(4))
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    let state = RandomState::new();
    for a in &all {
        for b in &all {
            assert_eq!(a.cmp(b) == Ordering::Equal, a == b, "{a:?} against {b:?}");
            assert_eq!(a.cmp(b), b.cmp(a).reverse(), "{a:?} against {b:?}");
            if a == b {
                assert_eq!(state.hash_one(a), state.hash_one(b), "{a:?} against {b:?}");
            }
        }
    }
}

/// Choosing `/` or `\` for a separator changes no comparison: `cmp` gives the same answer for a
/// pair of paths and for the same pair with every `/` written `\`.
///
/// Mutant: `cmp` compares the raw bytes, where `/` sorts before `\`.
#[skuld::test]
fn order_ignores_the_choice_of_separator() {
    // Writing every `/` as `\` would spell the device path `\\?/x` as the verbatim `\\?\x`.
    let pairs: Vec<(PathBuf, PathBuf)> = parsed_grid(&small_paths_up_to(4))
        .into_iter()
        .filter_map(|(_, path)| {
            let folded = path.to_str().unwrap().replace('/', "\\");
            (!folded.starts_with(r"\\?\")).then(|| (path, p(&folded)))
        })
        .collect();
    assert_eq!(p("C:/a").cmp(&p(r"C:\a")), Ordering::Equal);
    assert_eq!(p("C:/b").cmp(&p(r"C:\a")), Ordering::Greater);
    for (a, folded_a) in &pairs {
        for (b, folded_b) in &pairs {
            assert_eq!(a.cmp(b), folded_a.cmp(folded_b), "{a:?} against {b:?}");
        }
    }
}

/// Order is by anchor, then component by component, and anchors in the order `Anchor` declares.
///
/// Mutant: order by the bytes, where `-` sorts before `\`.
#[skuld::test]
fn order_is_anchor_then_components() {
    assert!(p(r"a\b") < p("a-b"));
    assert!(p("a") < p(r"\a"));
    assert!(p(r"\a") < p(r"C:\a"));
    assert!(p(r"C:\z") < p(r"\\s\h"));
    assert!(p(r"\\s\h") < p(r"\\.\d"));
}

/// Over the small paths, the order is total and groups paths by anchor: sorted, every path is at
/// most every later one, and so is its anchor.
///
/// Mutant: `cmp` compares the components before the anchor, so `C:a` sorts before `\b`.
#[skuld::test]
fn order_is_total_and_grouped_by_anchor() {
    let mut all: Vec<PathBuf> = parsed_grid(&small_paths_up_to(4))
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    all.sort();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert!(a <= b, "{a:?} sorted before {b:?}");
            assert!(a.anchor() <= b.anchor(), "{a:?} sorted before {b:?}");
        }
    }
}

/// Names compare by code point, a lone surrogate at its own value, not by UTF-16 unit: U+1F600
/// (`D83D DE00`) sorts after U+E000.
///
/// Mutant: names compare by their UTF-16 units.
#[skuld::test]
fn names_order_by_code_point() {
    assert!(p("\u{E000}") < p("\u{1F600}"));
    assert!(p("C:\\\u{FFFF}") < p("C:\\\u{10000}"));
    let lone = wide(&[0xD800]);
    assert!(p("\u{D7FF}") < lone);
    assert!(lone < p("\u{E000}"));
}

/// A borrowed `Path` finds an owned key spelled with the other separator.
///
/// Mutant: the hash uses the raw bytes, so `/` and `\` hash apart.
#[skuld::test]
fn a_set_finds_a_path_by_either_separator() {
    let set: HashSet<PathBuf> = [p(r"C:\a\b")].into();
    assert!(set.contains(p("C:/a/b").as_path()));
    assert!(!set.contains(p(r"C:\a\.\b").as_path()));
}

// Join ================================================================================================================

/// `join` follows std's `push`: an rhs with a drive, share or device replaces the lhs; a rooted
/// rhs keeps the lhs's drive, share or device; a relative rhs appends after a `\`. Each `want` is
/// std's result.
///
/// Mutant: a rooted rhs replaces the lhs entirely, so `C:\a` joined with `\x` is `\x`.
#[skuld::test]
fn join_follows_std() {
    let cases = [
        (r"C:\a", r"\x", r"C:\x"),
        (r"C:a", r"\x", r"C:\x"),
        (r"\\s\h\a", r"\x", r"\\s\h\x"),
        (r"\\.\d\a", r"\x", r"\\.\d\x"),
        (r"\a", r"\x", r"\x"),
        ("a", r"\x", r"\x"),
        (r"C:\a", "D:x", "D:x"),
        (r"C:\a", "C:x", "C:x"),
        ("a", r"\\s\h", r"\\s\h"),
        (r"C:\a", "b", r"C:\a\b"),
        ("C:", "b", "C:b"),
        (r"C:\", "b", r"C:\b"),
        (r"\\s\h", "b", r"\\s\h\b"),
        (r"\\s\h\", "b", r"\\s\h\b"),
        ("", "b", "b"),
        ("a", "./b", r"a\./b"),
    ];
    for (lhs, rhs, want) in cases {
        let joined = p(lhs).join(&p(rhs));
        assert_eq!(joined.to_str(), Some(want), "{lhs:?} joined with {rhs:?}");
        assert_std_push(lhs, rhs, want);
    }
}

/// Where `join` deliberately differs from std's `push`, so that components stay as written: an
/// lhs ending in a separator still gets one before a relative rhs (std adds none), and an empty
/// rhs adds nothing (std adds `\`). Past an anchor alone, a trailing separator is the anchor's own,
/// and std agrees.
///
/// Mutant: std's rule, so `C:\a\` joined with `b` is `C:\a\b`, dropping the `Empty` component.
#[skuld::test]
fn join_keeps_components_where_std_does_not() {
    let cases = [
        (r"C:\a\", "b", r"C:\a\\b", r"C:\a\b"),
        (r"a\", "b", r"a\\b", r"a\b"),
        ("a", "", "a", r"a\"),
        (r"C:\a", "", r"C:\a", r"C:\a\"),
    ];
    for (lhs, rhs, want, std_want) in cases {
        let (lhs_path, rhs_path) = (p(lhs), p(rhs));
        let joined = lhs_path.join(&rhs_path);
        assert_eq!(joined.to_str(), Some(want), "{lhs:?} joined with {rhs:?}");
        let mut want_components: Vec<_> = lhs_path.components().collect();
        want_components.extend(rhs_path.components());
        assert_eq!(
            joined.components().collect::<Vec<_>>(),
            want_components,
            "{lhs:?} joined with {rhs:?}"
        );
        assert_std_push(lhs, rhs, std_want);
    }
}

/// Where `join` differs from std's `push` because std reads an anchor otherwise than Win32 does
/// (see `std_reads_the_anchor_otherwise`), and where an unfinished anchor's own separator is a
/// rooted rhs's root (see [`join_completes_an_unfinished_anchor`]).
///
/// Mutant: a drive is only an ASCII letter, as in std, so `C:\a` joined with `1:x` is `C:\a\1:x`.
#[skuld::test]
fn join_reads_anchors_as_win32_where_std_does_not() {
    let cases = [
        (r"C:\a", "1:x", "1:x", r"C:\a\1:x"),
        ("1:", r"\x", r"1:\x", r"\x"),
        (r"C:\a", r"\\s", r"\\s", r"C:\\s"),
        (r"\\?/", r"\x", r"\\?/x", r"\x"),
        (r"C:\a", r"\\.", r"\\.", r"C:\\."),
        (r"\\.\", r"\x", r"\\.\x", r"\\.\\x"),
    ];
    for (lhs, rhs, want, std_want) in cases {
        assert_eq!(p(lhs).join(&p(rhs)).to_str(), Some(want), "{lhs:?} joined with {rhs:?}");
        assert_std_push(lhs, rhs, std_want);
    }
}

/// On Windows, that std's `push` of `rhs` onto `lhs` is `want`; elsewhere std has no Windows
/// paths, and the tables stand as measured on Windows.
fn assert_std_push(lhs: &str, rhs: &str, want: &str) {
    #[cfg(windows)]
    {
        let mut pushed = std::path::PathBuf::from(lhs);
        pushed.push(rhs);
        assert_eq!(pushed.to_str(), Some(want), "std: {lhs:?} pushed with {rhs:?}");
    }
    #[cfg(not(windows))]
    let _ = (lhs, rhs, want);
}

/// An unfinished UNC or device anchor takes the rhs's first component, as Win32 reads the
/// string.
///
/// Mutant: the join adds no separator after `\\s`, giving the server `sh`.
#[skuld::test]
fn join_completes_an_unfinished_anchor() {
    assert_eq!(
        p(r"\\s").join(&p("h")).anchor(),
        Anchor::Unc {
            server: os("s"),
            share: os("h")
        }
    );
    assert_eq!(p(r"\\.").join(&p("d")).anchor(), Anchor::Device { name: os("d") });
    assert_eq!(
        p(r"\\s").join(&p(r"\h")).anchor(),
        Anchor::Unc {
            server: os("s"),
            share: os("h")
        }
    );
}

/// An unfinished anchor takes the first appended component whether or not its own separators are
/// there: `\\s\` and `\\s\\` joined with `b` have the share `b`, as `\\s` joined with `b` has.
///
/// Mutant: the join adds a second `\` after `\\s\`, so the share stays empty.
#[skuld::test]
fn join_completes_an_unfinished_anchor_with_or_without_its_separator() {
    let cases = [
        (r"\\s", "b", r"\\s\b"),
        (r"\\s\", "b", r"\\s\b"),
        (r"\\s", r"\b", r"\\s\b"),
        (r"\\s\", r"\b", r"\\s\b"),
        (r"\\", "b", r"\\\b"),
        (r"\\\", "b", r"\\\b"),
        (r"\\.", "b", r"\\.\b"),
        (r"\\.\", "b", r"\\.\b"),
        (r"\\.\", r"\b", r"\\.\b"),
        (r"\\?", "b", r"\\?/b"),
        (r"\\?/", "b", r"\\?/b"),
        (r"\\?/", r"\b", r"\\?/b"),
        (r"\\s\\", "b", r"\\s\\b"),
        (r"\\s\\", r"\b", r"\\s\\b"),
        (r"\\.\.", "b", r"\\.\.\b"),
        (r"\\.\..", r"\b", r"\\.\..\b"),
        (r"\\.\\", "b", r"\\.\\b"),
    ];
    for (lhs, rhs, want) in cases {
        let joined = p(lhs).join(&p(rhs));
        assert_eq!(joined.to_str(), Some(want), "{lhs:?} joined with {rhs:?}");
        let took = match joined.anchor() {
            Anchor::Unc { share, .. } => share,
            Anchor::Device { name } => name,
            other => panic!("{lhs:?} joined with {rhs:?} has the anchor {other:?}"),
        };
        assert_eq!(took, os("b"), "{lhs:?} joined with {rhs:?}");
    }
}

/// For every small path whose anchor lacks its share or device name but ends in separators after
/// the server (or `\\.`), dropping those separators changes no join's anchor or components. Except
/// for an rhs that starts with `.` or `..`: Win32 takes that as the share right after the server's
/// separator (`\\s\.` is the share `.`) but skips it after more separators (`\\s\\.` has none).
///
/// Mutant: the join adds no separator after an unfinished anchor, so `\\s` joined with `b` is the
/// server `sb`.
#[skuld::test]
fn an_unfinished_anchor_joins_the_same_with_or_without_its_separators() {
    let rhs_all = small_paths_up_to(3);
    for (_, lhs) in parsed_grid(&small_paths_up_to(5)) {
        if parts(lhs.bytes()).unfinished() != Some(true) {
            continue;
        }
        // `\\` itself stays: it is the UNC prefix, not a separator after the server.
        let mut text = lhs.to_str().unwrap();
        while text.len() > 2 && text.ends_with(['\\', '/']) {
            text = &text[..text.len() - 1];
        }
        let without = p(text);
        assert_eq!(parts(without.bytes()).unfinished(), Some(false), "{lhs:?}");
        // An empty rhs adds nothing, so it leaves each spelling as it was.
        for (_, rhs) in parsed_grid(&rhs_all).into_iter().filter(|(s, _)| !s.is_empty()) {
            if matches!(rhs.components().next(), Some(Component::CurDir | Component::ParentDir)) {
                continue;
            }
            let (joined, joined_without) = (lhs.join(&rhs), without.join(&rhs));
            let ctx = format!("{lhs:?} joined with {rhs:?} is {joined:?}, and without is {joined_without:?}");
            assert_eq!(joined.anchor(), joined_without.anchor(), "{ctx}");
            assert!(joined.components().eq(joined_without.components()), "{ctx}");
        }
    }
}

/// Completing `\\?` never spells the verbatim prefix: the separator after it is written `/`, so
/// the path stays the device path Win32 reads `\\?` as.
///
/// Mutant: the `\` is kept, so `\\?` joined with `x` is stored as `\\?\x`.
#[skuld::test]
fn completing_an_unfinished_anchor_never_spells_verbatim() {
    for rhs in ["x", r"\x", "/x"] {
        let joined = p(r"\\?").join(&p(rhs));
        assert_eq!(joined.to_str(), Some(r"\\?/x"), "{rhs:?}");
        assert_eq!(joined.anchor(), Anchor::Device { name: os("x") }, "{rhs:?}");
    }
    let mut buf = p(r"\\?");
    buf.set_file_name(os("z"));
    assert_eq!(buf.to_str(), Some(r"\\?/z"));
}

/// For every pair of small paths, the joined path holds no verbatim prefix and parses back to
/// itself.
///
/// Mutant: the `\` after `\\?` is kept, so the join spells `\\?\`.
#[skuld::test]
fn join_reparses_to_itself() {
    let all = small_paths_up_to(4);
    let rhs_all = small_paths_up_to(3);
    let rhs_all = parsed_grid(&rhs_all);
    for (_, lhs) in parsed_grid(&all) {
        for (_, rhs) in &rhs_all {
            let joined = lhs.join(rhs);
            let ctx = format!("{lhs:?} joined with {rhs:?} is {joined:?}");
            assert!(!is_verbatim_spelling(joined.as_os_str()), "{ctx}");
            let again = PathBuf::parse(joined.as_os_str()).unwrap();
            assert_eq!(again.to_str(), joined.to_str(), "{ctx}");
        }
    }
}

/// For every pair of small paths, a drive, share or device rhs replaces the lhs, a rooted rhs
/// keeps the lhs's drive, share or device and takes the rhs's components, and a relative rhs adds
/// its components after the lhs's. Unfinished anchors (`\\s`, `\\.`) are the exception
/// [`join_completes_an_unfinished_anchor`] covers.
///
/// Mutant: no separator is added after a share, so `\\s\h` joined with `b` is `\\s\hb`.
#[skuld::test]
fn join_concatenates_components() {
    let mut lhs_all = small_paths_up_to(4);
    lhs_all.extend([r"\\s\h", r"\\s\h\", r"\\s\h\a", r"\\.\d", r"\\.\d\a", r"C:\a"].map(String::from));
    let rhs_all = small_paths_up_to(3);
    let rhs_all = parsed_grid(&rhs_all);
    for (_, lhs) in parsed_grid(&lhs_all) {
        if has_unfinished_anchor(&lhs) {
            continue;
        }
        for (_, rhs) in &rhs_all {
            let joined = lhs.join(rhs);
            let ctx = format!("{lhs:?} joined with {rhs:?} is {joined:?}");
            let keeps_lhs_prefix = matches!(
                lhs.anchor(),
                Anchor::Drive { .. } | Anchor::Unc { .. } | Anchor::Device { .. }
            );
            match rhs.anchor() {
                Anchor::None => {
                    let mut want: Vec<_> = lhs.components().collect();
                    want.extend(rhs.components());
                    assert_eq!(joined.components().collect::<Vec<_>>(), want, "{ctx}");
                    assert_eq!(joined.anchor(), lhs.anchor(), "{ctx}");
                }
                Anchor::Rooted if keeps_lhs_prefix => {
                    let want_anchor = match lhs.anchor() {
                        Anchor::Drive { drive, .. } => Anchor::Drive { drive, rooted: true },
                        other => other,
                    };
                    assert_eq!(joined.anchor(), want_anchor, "{ctx}");
                    assert_eq!(
                        joined.components().collect::<Vec<_>>(),
                        rhs.components().collect::<Vec<_>>(),
                        "{ctx}"
                    );
                }
                _ => assert_eq!(joined.to_str(), rhs.to_str(), "{ctx}"),
            }
        }
    }
}

/// `push` is an in-place `join`.
///
/// Mutant: `push` ignores a rooted rhs.
#[skuld::test]
fn push_is_join() {
    let mut buf = p(r"C:\a\");
    buf.push(&p("b"));
    assert_eq!(buf.to_str(), Some(r"C:\a\\b"));
    buf.push(&p(r"\c"));
    assert_eq!(buf.to_str(), Some(r"C:\c"));
}

// Lexical normalisation ===============================================================================================

/// `lexically_normal` collapses `.`, `name\..` and repeated separators, keeps names and the
/// anchor as written, and writes `\` between components.
///
/// Mutant: it returns the path unchanged.
#[skuld::test]
fn lexically_normal_collapses_only_dots_and_separators() {
    let cases = [
        (r"C:\a\b\..\c", r"C:\a\c"),
        (r"C:\..", r"C:\"),
        (r"C:\..\a", r"C:\a"),
        (r"\..\a", r"\a"),
        (r"\\s\h\..\a", r"\\s\h\a"),
        (r"\\.\d\..", r"\\.\"),
        (r"C:..\a", r"C:..\a"),
        (r"..\a", r"..\a"),
        (r"a\\.\b", r"a\b"),
        (r"a/b", r"a\b"),
        ("C:/a/./b", r"C:/a\b"),
        (r"a.\b..\...", r"a.\b..\..."),
        (r"a \b", r"a \b"),
        (r"a\", r"a\"),
        (r"a\.", "a"),
        (r"a\b\..", "a"),
        (r"a\.\", r"a\"),
        (r"a\b\..\", r"a\"),
        (r"a\b\..\.", "a"),
        (r"a\\", r"a\"),
        (r"C:\a\.", r"C:\a"),
        (r"C:\a\b\..", r"C:\a"),
        (r"C:\a\b\..\.", r"C:\a"),
        (r"C:\a\.\", r"C:\a\"),
        (r"C:\a\b\..\", r"C:\a\"),
        (r"C:\a\..", r"C:\"),
        (r"C:\a\..\", r"C:\"),
        (r"\a\..", r"\"),
        (r"\a\.", r"\a"),
        (r"\\s\h\a\..", r"\\s\h"),
        (r"\\s\h\a\.", r"\\s\h\a"),
        (r"\\s\h\a\.\", r"\\s\h\a\"),
        (r"\\.\d\x\..", r"\\.\d"),
        (r"\\.\d\x\.", r"\\.\d\x"),
        (r"\\.\d\x\.\", r"\\.\d\x\"),
        (r"..\", r"..\"),
        (r"a\..\..\", r"..\"),
        (r"a\..", "."),
        (r"a\..\", r".\"),
        (r".\", r".\"),
        (r".\\", r".\"),
        ("a/../", r".\"),
        (r"C:a\..", "C:"),
        (r"C:a\..\", r"C:.\"),
        (r"C:.\", r"C:.\"),
        (r"C:..\", r"C:..\"),
        (r"\\s\h", r"\\s\h"),
        ("", ""),
    ];
    for (input, want) in cases {
        assert_eq!(p(input).lexically_normal().to_str(), Some(want), "input {input:?}");
    }
}

/// Under `\\.\`, and under `\\server\` when extra separators precede the share, the device name or
/// share is the first component, as Win32 reads it: `..` pops it, and the empty names, `.` and `..`
/// before it vanish. A share that directly follows the server's separator is no component and
/// stays. Each `want` is `GetFullPathNameW`'s, up to the choice of separator.
///
/// Mutant: the device name is part of the anchor, so `\\.\d\..` stays `\\.\d\`.
#[skuld::test]
fn lexically_normal_pops_a_device_name_or_a_loose_share() {
    let cases = [
        (r"\\.\d\..", r"\\.\", Some("")),
        (r"\\.\d\..\a", r"\\.\a", Some("a")),
        (r"\\.\C:\..\x", r"\\.\x", Some("x")),
        (r"\\.\d\..\..\x", r"\\.\x", Some("x")),
        ("//./d/../x", r"//./x", Some("x")),
        (r"\\?/d\..", r"\\?/", Some("")),
        (r"\\.\.\x", r"\\.\x", Some("x")),
        (r"\\.\\x", r"\\.\x", Some("x")),
        (r"\\.\..", r"\\.\", Some("")),
        (r"\\.\d\.", r"\\.\d", Some("d")),
        (r"\\.\d\.\", r"\\.\d\", Some("d")),
        (r"\\s\h\..", r"\\s\h", None),
        (r"\\s\h\.", r"\\s\h", None),
        (r"\\s\h\.\", r"\\s\h\", None),
        (r"\\s\\h\x", r"\\s\h\x", None),
        (r"\\s\\\h\.\x", r"\\s\h\x", None),
        ("//s//h/x", r"//s/h\x", None),
        (r"\\s\\", r"\\s\", None),
        (r"\\s\\h\..", r"\\s\", None),
        (r"\\s\\h\..\x", r"\\s\x", None),
        (r"\\s\\.\h", r"\\s\h", None),
        (r"\\\\h\..", r"\\\", None),
        (r"\\\h\..", r"\\\h", None),
        (r"\\s\.\h\..", r"\\s\.", None),
    ];
    for (input, want, device) in cases {
        let normal = p(input).lexically_normal();
        assert_eq!(normal.to_str(), Some(want), "input {input:?}");
        if let Some(name) = device {
            assert_eq!(normal.anchor(), Anchor::Device { name: os(name) }, "input {input:?}");
        }
    }
}

/// A first name that reads as a drive keeps a `.` before it, so the normal form stays relative.
///
/// Mutant: the `.` is dropped, so `.\a:` becomes the drive-relative `a:`.
#[skuld::test]
fn lexically_normal_keeps_a_drive_like_name_relative() {
    for (input, want) in [(r".\a:", r".\a:"), (r"x\..\a:b", r".\a:b"), (r".\.\a:\", r".\a:\")] {
        let normal = p(input).lexically_normal();
        assert_eq!(normal.to_str(), Some(want), "input {input:?}");
        assert_eq!(normal.anchor(), Anchor::None, "input {input:?}");
    }
}

/// For every small path, the normal form is a fixed point, has the same anchor (or, for a device
/// path, another device), and holds no `.` but the one in `.\`, no empty name but a last one after a
/// name, and no `..` after a name or at a root. Off Windows, it also holds the names and `..` a stack
/// reduction of the device name and components leaves; on Windows,
/// `lexically_normal_agrees_with_win32` checks the result against Win32 instead.
///
/// Mutant: `name\..` drops the `..` and keeps the name, so `a\..\b` becomes `a\b`.
#[skuld::test]
fn lexically_normal_result_is_normal() {
    for (input, path) in parsed_grid(&small_paths()) {
        let normal = path.lexically_normal();
        assert_eq!(normal.lexically_normal(), normal, "not idempotent on {input:?}");
        match path.anchor() {
            Anchor::Device { .. } => assert!(matches!(normal.anchor(), Anchor::Device { .. }), "anchor of {input:?}"),
            anchor => assert_eq!(normal.anchor(), anchor, "anchor of {input:?}"),
        }
        #[cfg(not(windows))]
        {
            let kept: Vec<_> = names_under_root(&normal)
                .into_iter()
                .filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir))
                .collect();
            assert_eq!(kept, reduce(&path), "names of the normal form of {input:?}");
        }
        if normal.to_str() == Some(".") {
            continue;
        }
        let all: Vec<_> = normal.components().collect();
        // A relative path that ends in a separator with no name before it is `.` and that
        // separator.
        let dot_then_separator = all.len() == 2 && all[0] == Component::CurDir && all[1] == Component::Empty;
        for (i, c) in all.iter().enumerate() {
            let last = i + 1 == all.len();
            match c {
                // A first name that reads as a drive keeps a `.` before it.
                Component::CurDir if i == 0 && all.get(1).is_some_and(reads_as_drive) => {}
                Component::CurDir if i == 0 && dot_then_separator => {}
                Component::CurDir => panic!("`.` in the normal form of {input:?}"),
                Component::Empty => assert!(
                    last && i > 0
                        && matches!(
                            all[i - 1],
                            Component::Normal(_) | Component::ParentDir | Component::CurDir
                        ),
                    "empty name at {i} in the normal form of {input:?}"
                ),
                Component::ParentDir => assert!(
                    (i == 0 && !has_root_separator(&normal)) || (i > 0 && all[i - 1] == Component::ParentDir),
                    "`..` after a name or at a root in the normal form of {input:?}"
                ),
                Component::Normal(_) => {}
            }
        }
    }
}

/// The names and `..` left after reducing `path`'s device name and components on a stack: a name is
/// pushed, `..` pops a name, is dropped at a root or under `\\.\`, and is pushed otherwise; `.` and
/// empty names vanish.
#[cfg(not(windows))]
fn reduce(path: &Path) -> Vec<Component<'_, OsStr>> {
    let rooted = has_root_separator(path) || matches!(path.anchor(), Anchor::Device { .. });
    let mut stack = Vec::new();
    for c in names_under_root(path) {
        match c {
            Component::Normal(_) => stack.push(c),
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                None if rooted => {}
                _ => stack.push(c),
            },
            Component::CurDir | Component::Empty => {}
        }
    }
    stack
}

/// A device path's name, if it has one, then the components: what Win32 resolves under `\\.\`.
#[cfg(not(windows))]
fn names_under_root(path: &Path) -> Vec<Component<'_, OsStr>> {
    let mut all = Vec::new();
    if let Anchor::Device { name } = path.anchor() {
        if !name.as_wtf8().is_empty() {
            all.push(Component::Normal(name));
        }
    }
    all.extend(path.components());
    all
}

// Parent and file name ================================================================================================

/// `parent` drops exactly the last component and the separator before it.
///
/// Mutant: std's `parent`, which skips a trailing separator and `.`.
#[skuld::test]
fn parent_drops_only_the_last_component() {
    let cases = [
        (r"C:\a\b", Some(r"C:\a")),
        (r"C:\a\b\", Some(r"C:\a\b")),
        (r"C:\a\.", Some(r"C:\a")),
        (r"C:\a", Some(r"C:\")),
        ("C:a", Some("C:")),
        ("a", Some("")),
        (r"\\s\h\x", Some(r"\\s\h\")),
        (r"\\.\d\x", Some(r"\\.\d\")),
        (r"C:\", None),
        ("C:", None),
        (r"\\s\h", None),
        (r"\\s\h\", None),
        ("", None),
    ];
    for (input, want) in cases {
        assert_eq!(p(input).parent().map(|x| x.to_str().unwrap()), want, "{input:?}");
    }
}

/// `parent` is the path without its last component, for every path that can spell that. A root
/// followed by a single `Empty` component spells only the root, so the parent of `C:\\x` is `C:\`.
///
/// Mutant: `parent` cuts at the offset within the components, dropping the anchor.
#[skuld::test]
fn parent_is_the_components_minus_the_last() {
    for (input, path) in parsed_grid(&small_paths()) {
        let all: Vec<_> = path.components().collect();
        let Some(parent) = path.parent() else {
            assert!(all.is_empty(), "{input:?} has components and no parent");
            continue;
        };
        let got: Vec<_> = parent.components().collect();
        let mut want = all[..all.len() - 1].to_vec();
        if has_root_separator(&path) && want == [Component::Empty] {
            want.clear();
        }
        assert_eq!(got, want, "parent of {input:?}");
        assert_eq!(parent.anchor(), path.anchor(), "anchor of the parent of {input:?}");
        let (whole, part) = (path.to_str().unwrap(), parent.to_str().unwrap());
        assert!(whole.starts_with(part), "{input:?}");
    }
}

/// `pop` truncates to the parent and reports whether there was one.
///
/// Mutant: `pop` returns `true` at the root.
#[skuld::test]
fn pop_truncates_to_the_parent() {
    let mut buf = p(r"C:\a\b\");
    assert!(buf.pop());
    assert_eq!(buf.to_str(), Some(r"C:\a\b"));
    let mut root = p(r"C:\");
    assert!(!root.pop());
    assert_eq!(root.to_str(), Some(r"C:\"));
}

/// The file name is the last component when it is a name.
///
/// Mutant: std's `file_name`, which skips a trailing separator.
#[skuld::test]
fn file_name_is_a_trailing_normal_name() {
    assert_eq!(p(r"C:\a\b").file_name(), Some(os("b")));
    assert_eq!(p("C:b").file_name(), Some(os("b")));
    assert_eq!(p(r"a\").file_name(), None);
    assert_eq!(p(r"a\..").file_name(), None);
    assert_eq!(p(r"C:\").file_name(), None);
    assert_eq!(p(r"\\s\h").file_name(), None);
}

/// `set_file_name` replaces a trailing name and otherwise appends, keeping every other component.
///
/// Mutant: it always appends.
#[skuld::test]
fn set_file_name_replaces_only_a_name() {
    let cases = [
        (r"C:\a\b", r"C:\a\z"),
        ("C:b", "C:z"),
        (r"a\", r"a\\z"),
        (r"C:\", r"C:\z"),
        ("C:", "C:z"),
        (r"\\s\h", r"\\s\h\z"),
        (r"C:\\x", r"C:\\z"),
    ];
    for (input, want) in cases {
        let mut buf = p(input);
        buf.set_file_name(os("z"));
        assert_eq!(buf.to_str(), Some(want), "{input:?}");
    }
    // A name that reads as a drive stays a component: after a separator, or after a `.` where it
    // would start the path.
    for (input, want) in [("x", r".\a:"), ("", r".\a:"), ("C:x", "C:a:")] {
        let mut buf = p(input);
        buf.set_file_name(os("a:"));
        assert_eq!(buf.to_str(), Some(want), "{input:?}");
    }
    let mut buf = p(r"C:\a\");
    buf.set_file_name(os("D:"));
    assert_eq!(buf.components().next_back(), Some(n("D:")));
}

/// `set_file_name` changes the last component and nothing else, for every small path.
///
/// Mutant: `set_file_name` is `pop` then `push`, which turns `C:\\x` into `C:\z`.
#[skuld::test]
fn set_file_name_changes_only_the_last_component() {
    for (input, path) in parsed_grid(&small_paths()) {
        if has_unfinished_anchor(&path) {
            continue;
        }
        let mut buf = path.clone();
        buf.set_file_name(os("z"));
        let mut want: Vec<_> = path.components().collect();
        if path.file_name().is_some() {
            want.pop();
        }
        want.push(n("z"));
        assert_eq!(buf.components().collect::<Vec<_>>(), want, "set_file_name on {input:?}");
        assert_eq!(buf.anchor(), path.anchor(), "anchor of {input:?}");
    }
}

/// A name holding a separator is not one component: a contract, asserted in debug.
///
/// Mutant: the assertion removed, so `a\b` with `x/y` becomes `a\x/y`.
#[skuld::test]
fn set_file_name_refuses_a_path_in_debug() {
    for name in ["x/y", r"x\y"] {
        let caught = std::panic::catch_unwind(|| p(r"a\b").set_file_name(os(name)));
        assert_eq!(caught.is_err(), cfg!(debug_assertions), "{name:?}");
    }
}

// Strings and encodings ===============================================================================================

/// UTF-16 round-trips through a path, lone surrogates and pairs included.
///
/// Mutant: a lone surrogate becomes U+FFFD on the way in.
#[skuld::test]
fn wide_round_trips() {
    for units in [
        c_root_then(&[0xD800]),
        c_root_then(&[0xDC00, u16::from(b'a')]),
        c_root_then(&[0xD83D, 0xDE00]),
        c_root_then(&[0xDE00, 0xD83D]),
        "é".encode_utf16().collect(),
        vec![],
    ] {
        let path = wide(&units);
        assert_eq!(path.as_os_str().to_wide(), units, "{units:X?}");
        assert_eq!(OsString::from_wide(&units).to_wide(), units, "{units:X?}");
    }
}

/// A surrogate pair from UTF-16 is one character, so the path is valid Unicode.
///
/// Mutant: each half is stored on its own, so `to_str` fails.
#[skuld::test]
fn a_surrogate_pair_is_one_character() {
    assert_eq!(wide(&c_root_then(&[0xD83D, 0xDE00])).to_str(), Some("C:\\\u{1F600}"));
}

/// The native bytes are the UTF-16 units, little-endian.
///
/// Mutant: they are the stored WTF-8.
#[skuld::test]
fn native_bytes_are_utf16le() {
    let path = wide(&[u16::from(b'a'), 0xD800]);
    assert_eq!(path.to_native_bytes(), Cow::<[u8]>::Owned(vec![b'a', 0, 0x00, 0xD8]));
    assert_eq!(
        p("\u{1F600}").to_native_bytes(),
        Cow::<[u8]>::Owned(vec![0x3D, 0xD8, 0x00, 0xDE])
    );
}

/// `to_str` is exact or nothing; `to_string_lossy` replaces each lone surrogate with one U+FFFD.
///
/// Mutant: the lossy form decodes the stored WTF-8 as UTF-8, giving three U+FFFD per surrogate.
#[skuld::test]
fn to_str_is_exact_or_nothing() {
    assert_eq!(p(r"C:\é").to_str(), Some(r"C:\é"));
    let lone = wide(&c_root_then(&[0xD800, u16::from(b'x'), 0xDFFF]));
    assert_eq!(lone.to_str(), None);
    assert_eq!(lone.to_string_lossy(), "C:\\\u{FFFD}x\u{FFFD}");
    assert_eq!(lone.as_os_str().to_str(), None);
}

/// `Debug` is quoted and escaped, and shows a lone surrogate as an escape no real character
/// prints as.
///
/// Mutant: `Debug` is the lossy string.
#[skuld::test]
fn debug_is_faithful_for_a_lone_surrogate() {
    assert_eq!(format!("{:?}", wide(&c_root_then(&[0xD800]))), r#""C:\\\u{D800}""#);
    assert_eq!(format!("{:?}", p(r"C:\u{D800}")), r#""C:\\u{D800}""#);
    assert_eq!(format!("{:?}", p("a\"b\n")), r#""a\"b\n""#);
    assert_eq!(format!("{:?}", os("é")), r#""é""#);
}

/// `display` replaces each lone surrogate with one U+FFFD.
///
/// Mutant: `display` writes the `Debug` form.
#[skuld::test]
fn display_is_lossy() {
    let path = wide(&c_root_then(&[0xD800, 0xDBFF]));
    assert_eq!(path.display().to_string(), "C:\\\u{FFFD}\u{FFFD}");
    assert_eq!(p(r"C:\é b").display().to_string(), r"C:\é b");
}

/// `Debug` of `display()` is `Debug` of the path, so a lone surrogate stays visible in logs.
///
/// Mutant: `Debug` of `display()` debug-prints the lossy string.
#[skuld::test]
fn display_debug_is_the_path_debug() {
    for path in [wide(&c_root_then(&[0xD800])), p("a\"b"), p("")] {
        assert_eq!(format!("{:?}", path.display()), format!("{path:?}"));
    }
}

/// The `std` conversions keep every unit, lone surrogates included, and `from_std_path` parses as
/// `parse` does, refusals included. They exist only on Windows, where std's strings are UTF-16, so
/// only the Windows lanes run this.
///
/// Mutant: `to_os_string` goes through the lossy string.
#[cfg(windows)]
#[skuld::test]
fn std_conversions_round_trip() {
    use std::os::windows::ffi::OsStrExt;
    let units = c_root_then(&[0xD800, u16::from(b'x')]);
    let path = wide(&units);
    let std_os = path.as_os_str().to_os_string();
    assert_eq!(std_os.encode_wide().collect::<Vec<_>>(), units);
    assert_eq!(PathBuf::from_std_path(std::path::Path::new(&std_os)).unwrap(), path);
    assert_eq!(
        PathBuf::from_std_path(std::path::Path::new(r"\\?\C:\x")).unwrap(),
        p(r"C:\x")
    );
    assert_eq!(
        PathBuf::from_std_path(std::path::Path::new(r"\\?\UNC\.\x")),
        Err(ParseError::UnspellableUncServer)
    );
    let std_os = std::ffi::OsString::from("é");
    assert_eq!(OsString::from(std_os.as_os_str()).to_str(), Some("é"));
}

/// Whether `c` is a name that would read as a drive at the start of a path.
fn reads_as_drive(c: &Component<'_, OsStr>) -> bool {
    matches!(c, Component::Normal(name) if p(name.to_str().unwrap()).drive().is_some())
}

/// Every path of up to five units over `{a, ., :, ?, \, /}`, and over the same with `a` replaced by
/// `U`, `N`, `C` and `é`, which reach `UNC` and a drive past ASCII.
fn small_paths() -> Vec<String> {
    let mut all = small_paths_up_to(5);
    all.extend(paths_over(&["U", "N", "C", "é", ".", ":", "?", "\\", "/"], 5));
    all.sort_unstable();
    all.dedup();
    all
}

/// Every path over `{a, ., :, ?, \, /}` of up to `max_len` units.
fn small_paths_up_to(max_len: usize) -> Vec<String> {
    paths_over(&["a", ".", ":", "?", "\\", "/"], max_len)
}

/// Every string of up to `max_len` letters of `alphabet`.
/// The device path `plain` without its first empty name between two others.
fn without_one_empty_name(plain: &str) -> String {
    let mut names: Vec<&str> = plain[4..].split('\\').collect();
    let inner = 1..names.len().saturating_sub(1).max(1);
    if let Some(at) = inner.into_iter().find(|&at| names[at].is_empty()) {
        names.remove(at);
    }
    format!("{}{}", &plain[..4], names.join("\\"))
}

fn paths_over(alphabet: &[&str], max_len: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut level = vec![String::new()];
    for _ in 0..max_len {
        level = level
            .iter()
            .flat_map(|s| alphabet.iter().map(move |c| format!("{s}{c}")))
            .collect();
        all.extend(level.iter().cloned());
    }
    all
}

/// Each of `inputs` with its parse. Only a verbatim spelling holding `/` or a `.`, `..` or empty
/// name may be refused; it is skipped. Any other refusal fails the test.
fn parsed_grid(inputs: &[String]) -> Vec<(&str, PathBuf)> {
    inputs
        .iter()
        .filter_map(|s| match PathBuf::parse(s.as_str()) {
            Ok(path) => Some((s.as_str(), path)),
            Err(ParseError::SlashInVerbatim | ParseError::DotOrEmptyNameInVerbatim) if s.starts_with(r"\\?\") => None,
            Err(e) => panic!("{s:?} refused: {e}"),
        })
        .collect()
}

/// The length of the anchor's text without its root separator.
fn head_len(path: &Path) -> usize {
    parts(path.bytes()).head
}

/// Whether a root separator ends the anchor.
fn has_root_separator(path: &Path) -> bool {
    parts(path.bytes()).root
}

/// Whether the anchor would take a following component as its own: a UNC path with no share or a
/// device path with no name, and no root separator after it.
fn has_unfinished_anchor(path: &Path) -> bool {
    parts(path.bytes()).unfinished().is_some()
}

// Agreement with std ==================================================================================================

/// Whether std reads the anchor otherwise than Win32, and so this crate, does. std takes only an
/// ASCII letter for a drive (Win32 takes any unit: `1:`, `::`); reads a UNC path missing its server
/// or share (`\\s`) as a root and names; and reads the nameless devices `\\.`, `\\?` and `\\?/` as a
/// root and a name, or as UNC. (`\\?/d` it reads as the UNC server `?` and share `d`, which agrees
/// in every check here.)
#[cfg(windows)]
fn std_reads_the_anchor_otherwise(path: &Path) -> bool {
    match path.anchor() {
        Anchor::Drive { drive, .. } => !u8::try_from(drive.unit()).is_ok_and(|b| b.is_ascii_alphabetic()),
        Anchor::Unc { server, share } => server.as_wtf8().is_empty() || share.as_wtf8().is_empty(),
        Anchor::Device { name } => name.as_wtf8().is_empty() && (path.bytes()[2] == b'?' || path.bytes().len() == 3),
        Anchor::None | Anchor::Rooted => false,
    }
}

/// The names and `..` of `path`, the components std and this crate both keep.
#[cfg(windows)]
fn std_names(path: &std::path::Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(name) => Some(name.to_str().unwrap().to_owned()),
            std::path::Component::ParentDir => Some("..".to_owned()),
            _ => None,
        })
        .collect()
}

/// `path`'s anchor, `drive`, `is_rooted`, `as_unc` and root are what std's `Prefix` and `has_root`
/// say of `std_path`, its spelling in std: a drive is `Prefix::Disk`, a UNC path `Prefix::UNC`
/// with the same server and share, a device path `Prefix::DeviceNS` with the same name. A UNC or
/// device prefix has an implicit root; a drive has one only with a separator.
///
/// Mutant: `is_rooted` is also true for a UNC path, whose root std counts but whose anchor is not
/// `Rooted`.
#[cfg(windows)]
fn assert_std_prefix_and_root(path: &Path, std_path: &std::path::Path) {
    use std::path::Prefix;
    let std_prefix = match std_path.components().next() {
        Some(std::path::Component::Prefix(prefix)) => Some(prefix.kind()),
        _ => None,
    };
    let ctx = format!("{path:?} and std's {std_prefix:?}");
    let name_of = |s: &std::ffi::OsStr| s.to_str().unwrap().to_owned();
    let unc = path.as_unc().map(|u| {
        (
            u.server.to_str().unwrap().to_owned(),
            u.share.to_str().unwrap().to_owned(),
        )
    });
    match (path.anchor(), std_prefix) {
        (Anchor::None | Anchor::Rooted, None) => {}
        (Anchor::Drive { .. }, Some(Prefix::Disk(_))) => {}
        (Anchor::Unc { .. }, Some(Prefix::UNC(server, share))) => {
            assert_eq!(unc, Some((name_of(server), name_of(share))), "{ctx}")
        }
        (Anchor::Device { name }, Some(Prefix::DeviceNS(std_name))) => {
            assert_eq!(name.to_str().unwrap(), name_of(std_name), "{ctx}")
        }
        _ => panic!("anchors differ: {ctx}"),
    }
    // std reads the letter in upper case; the filter on std's anchors leaves only ASCII letters.
    let drive_letter = path
        .drive()
        .map(|d| u8::try_from(d.unit()).unwrap().to_ascii_uppercase());
    assert_eq!(
        drive_letter,
        match std_prefix {
            Some(Prefix::Disk(letter)) => Some(letter),
            _ => None,
        },
        "drive of {ctx}"
    );
    assert_eq!(
        unc.is_some(),
        matches!(std_prefix, Some(Prefix::UNC(..))),
        "as_unc of {ctx}"
    );
    assert_eq!(
        path.is_rooted(),
        std_prefix.is_none() && std_path.has_root(),
        "is_rooted of {ctx}"
    );
    let rooted = match path.anchor() {
        Anchor::None => false,
        Anchor::Drive { rooted, .. } => rooted,
        Anchor::Rooted | Anchor::Unc { .. } | Anchor::Device { .. } => true,
    };
    assert_eq!(rooted, std_path.has_root(), "has_root of {ctx}");
}

/// Over every pair of small paths whose anchors std reads as Win32 does, `join` is std's `push`,
/// and `is_absolute` and the names and `..` of the components are std's. The only deviations are
/// the joins [`join_keeps_components_where_std_does_not`] lists (an empty rhs, and a relative rhs
/// after a component and a trailing separator) and a rooted rhs after an unfinished anchor, which
/// [`join_reads_anchors_as_win32_where_std_does_not`] lists.
///
/// Mutant: a relative rhs after a share gets no separator, so `\\s\h` joined with `b` is `\\s\hb`.
#[cfg(windows)]
#[skuld::test]
fn join_shape_and_names_agree_with_std() {
    let std_of = |path: &Path| std::path::PathBuf::from(path.as_os_str().to_os_string());
    let keep = |path: &PathBuf| !std_reads_the_anchor_otherwise(path);
    let mut lhs_inputs = small_paths_up_to(4);
    // Complete shares and devices are longer than the small paths.
    lhs_inputs.extend(
        [
            r"\\s\h", r"\\s\h\", r"\\s\h\a", r"\\s\h\\", r"\\.\d", r"\\.\d\", r"\\.\d\a", r"C:\a",
        ]
        .map(String::from),
    );
    let lhs_all: Vec<PathBuf> = parsed_grid(&lhs_inputs)
        .into_iter()
        .map(|(_, path)| path)
        .filter(keep)
        .collect();
    let rhs_all: Vec<PathBuf> = parsed_grid(&small_paths_up_to(3))
        .into_iter()
        .map(|(_, path)| path)
        .filter(|path| keep(path) && !path.as_os_str().as_wtf8().is_empty())
        .collect();
    for lhs in &lhs_all {
        let std_lhs = std_of(lhs);
        assert_eq!(lhs.is_absolute(), std_lhs.is_absolute(), "is_absolute of {lhs:?}");
        assert_std_prefix_and_root(lhs, &std_lhs);
        let names: Vec<String> = lhs
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name.to_str().unwrap().to_owned()),
                Component::ParentDir => Some("..".to_owned()),
                Component::CurDir | Component::Empty => None,
            })
            .collect();
        assert_eq!(names, std_names(&std_lhs), "names of {lhs:?}");
        let separator_after_component = lhs.components().next_back() == Some(Component::Empty);
        for rhs in &rhs_all {
            let deviates = match rhs.anchor() {
                Anchor::None => separator_after_component,
                Anchor::Rooted => has_unfinished_anchor(lhs),
                _ => false,
            };
            if deviates {
                continue;
            }
            let mut std_joined = std_lhs.clone();
            std_joined.push(std_of(rhs));
            assert_eq!(
                lhs.join(rhs).to_str(),
                std_joined.to_str(),
                "{lhs:?} joined with {rhs:?}"
            );
        }
    }
}

// Agreement with Win32 ================================================================================================

#[cfg(windows)]
#[path = "windows_tests/win32.rs"]
mod win32;
