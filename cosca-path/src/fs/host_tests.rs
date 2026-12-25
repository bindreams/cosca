use std::io;

use super::{absence_as_not_found, is_absence};
use crate::fs::{Filesystem, HostFilesystem};
#[cfg(windows)]
use crate::PurePath;

#[cfg(unix)]
use crate::posix::PathBuf;
#[cfg(windows)]
use crate::windows::PathBuf;

/// `p`, a `std` path, as a cosca-path path.
fn host(p: &std::path::Path) -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from_std_path(p).unwrap();
    #[cfg(unix)]
    return crate::posix::Path::from_std_path(p).to_path_buf();
}

/// The `non_root` precondition, as `src/test_groups.rs` shapes a group's: `COSCA_TEST_NON_ROOT=0`
/// turns the tests that need it off, and without that opt-out they run and fail under root.
mod non_root {
    pub(super) fn enabled() -> Result<(), String> {
        match std::env::var("COSCA_TEST_NON_ROOT").as_deref() {
            Ok("0") => Err("COSCA_TEST_NON_ROOT=0".to_owned()),
            _ => Ok(()),
        }
    }
}

/// Fails the test where the process is root (a Unix concept): root reads any file and searches any
/// directory, so a test of what needs no permission would pass whatever the code does.
#[skuld::fixture(requires = [non_root::enabled])]
fn non_root() -> Result<(), String> {
    #[cfg(unix)]
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err(
            "this test needs a non-root user, and this process is root; set COSCA_TEST_NON_ROOT=0 to have it ignored"
                .to_owned(),
        );
    }
    Ok(())
}

/// The errors the OS gives for "nothing there" are absence, and the ones that only look like it are
/// not. Each case is made by a real `std::fs::metadata` call, whose code is checked first, so the
/// test cannot agree with a wrong code in `is_absence`.
///
/// `ERROR_INVALID_DRIVE` (15) is not in `is_absence`'s list: no call gives it. A missing drive is
/// `PATH_NOT_FOUND` (`Q:\x`, `\\?\Q:\x` and every other drive spelling measured on build 26100 give
/// 3), and `RtlNtStatusToDosError` maps no NT status to 15.
///
/// Mutants: a list missing one of the codes the calls give; deciding on `ErrorKind::NotFound`, which
/// `std` also gives `ERROR_BAD_NETPATH` and `ERROR_BAD_NET_NAME` (an unreachable share may only be
/// unreachable for now).
#[skuld::test]
fn host_filesystem_treats_what_the_os_reports_as_absence(#[fixture(non_root)] _non_root: &()) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let under = |name: &str| dir.path().join(name);
    let fails = |what: &str, path: &std::path::Path| std::fs::metadata(path).expect_err(what);

    // What the OS says for each case; for absence, with the raw code it says it with, where one code
    // is the same on every build. A file with a trailing separator is not listed: hosts differ on it.
    #[cfg(windows)]
    let (absent, present) = (
        [
            ("a missing file", fails("a missing file", &under("missing")), Some(2)),
            (
                "a missing directory",
                fails("a missing directory", &under("missing").join("x")),
                Some(3),
            ),
            // `|` is not a Windows name character.
            (
                "a name no filesystem accepts",
                fails("a bad name", &under("bad|name")),
                Some(123),
            ),
            (
                "a UNC path with no share",
                fails("a UNC path with no share", std::path::Path::new(r"\\?\UNC\x")),
                Some(161),
            ),
        ],
        // `localhost` resolves without network traffic; its missing share is BAD_NET_NAME, or
        // BAD_NETPATH where no server answers.
        [(
            "an unreachable share",
            fails("a share", std::path::Path::new(r"\\localhost\cosca-no-such-share\x")),
        )],
    );
    #[cfg(unix)]
    let (absent, present) = {
        use std::os::unix::fs::PermissionsExt;

        let locked = under("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fails("a directory the caller may not search", &locked.join("x"));
        // The directory is removed with the temporary one.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let looped = under("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        (
            [
                (
                    "a missing file",
                    fails("a missing file", &under("missing")),
                    Some(libc::ENOENT),
                ),
                (
                    "a file used as a directory",
                    fails("a file as a directory", &file.join("x")),
                    Some(libc::ENOTDIR),
                ),
            ],
            [
                ("a directory the caller may not search", denied),
                ("a link that loops", fails("a link that loops", &looped)),
                (
                    "a name that is too long",
                    fails("a long name", &under(&"a".repeat(300))),
                ),
            ],
        )
    };
    for (what, e, code) in absent {
        if code.is_some() {
            assert_eq!(e.raw_os_error(), code, "{what}: {e:?}");
        }
        assert!(is_absence(&e), "{what}: {e:?}");
    }
    for (what, e) in present {
        assert!(!is_absence(&e), "{what}: {e:?}");
    }
    // An error with no OS code is judged by its kind.
    assert!(is_absence(&io::Error::from(io::ErrorKind::NotFound)));
    assert!(!is_absence(&io::Error::from(io::ErrorKind::PermissionDenied)));
}

fn with_separator(p: &std::path::Path) -> PathBuf {
    host(std::path::Path::new(&format!(
        "{}{}",
        p.display(),
        std::path::MAIN_SEPARATOR
    )))
}

/// A path that ends in a separator names a directory: for a file, `HostFilesystem` reports it
/// absent in `is_file`, `is_dir` and `same_file`, whichever answer this host's OS gives for it; a
/// directory stays one.
///
/// Mutants: the rule dropped from `is_file` or `same_file` (red only where the OS answers `Ok` for
/// `file\`); a directory with the separator reported absent.
#[skuld::test]
fn host_filesystem_reads_a_file_with_a_trailing_separator_as_absent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let (file_p, file_sep, dir_p, dir_sep) = (
        host(&file),
        with_separator(&file),
        host(dir.path()),
        with_separator(dir.path()),
    );
    let fs = HostFilesystem;

    assert!(!fs.is_file(&file_sep).unwrap());
    assert!(!fs.is_dir(&file_sep).unwrap());
    assert_eq!(
        fs.same_file(&file_sep, &file_p).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        fs.same_file(&file_p, &file_sep).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    assert!(fs.is_dir(&dir_sep).unwrap());
    assert!(!fs.is_file(&dir_sep).unwrap());
    assert_eq!(fs.canonical(&dir_sep).unwrap(), fs.canonical(&dir_p).unwrap());
    assert!(fs.same_file(&dir_sep, &dir_p).unwrap());
}

/// Given an OS answer of `Ok` for a path that ends in a separator, `metadata` is `None` unless the
/// target is a directory; a path without the separator keeps the answer. The `Ok` is stated, so
/// the test does not depend on what this host's OS says for `file\`.
///
/// Mutants: the rule dropped; the rule applied to a path with no trailing separator; the directory
/// refused.
#[skuld::test]
fn a_trailing_separator_makes_a_stated_ok_for_a_file_absent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let (file_meta, dir_meta) = (
        std::fs::metadata(&file).unwrap(),
        std::fs::metadata(dir.path()).unwrap(),
    );
    let says_ok = |meta: &std::fs::Metadata| {
        let meta = meta.clone();
        move |_: &super::Path| Ok(meta)
    };

    let answer = |p: &PathBuf, meta: &std::fs::Metadata| super::metadata_using(p, says_ok(meta)).unwrap();
    assert!(answer(&with_separator(&file), &file_meta).is_none());
    assert!(answer(&host(&file), &file_meta).is_some_and(|m| m.is_file()));
    assert!(answer(&with_separator(dir.path()), &dir_meta).is_some_and(|m| m.is_dir()));
}

/// `same_file` applies the trailing-separator rule to the object it opened, not to the name: the file
/// opened for `x/` is absent although `x` has become a directory since, and the directory opened for
/// `y/` is one although `y` has become a file. The files are opened without the separator.
///
/// Mutants: the rule dropped from `named`; the rule asked of the path again.
#[cfg(any(windows, target_os = "linux", target_os = "android"))]
#[skuld::test]
fn same_file_applies_the_separator_rule_to_the_open_file() {
    use super::identity::named;

    let dir = tempfile::tempdir().unwrap();
    let (x, y) = (dir.path().join("x"), dir.path().join("y"));
    std::fs::write(&x, b"").unwrap();
    std::fs::create_dir(&y).unwrap();
    let open = |p: &std::path::Path| {
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            // A directory opens only with this flag.
            options
                .access_mode(0)
                .custom_flags(windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0);
        }
        options.open(p).unwrap()
    };
    let (file, directory) = (open(&x), open(&y));
    std::fs::rename(&x, dir.path().join("was-x")).unwrap();
    std::fs::rename(&y, dir.path().join("was-y")).unwrap();
    std::fs::create_dir(&x).unwrap();
    std::fs::write(&y, b"").unwrap();

    let answer = |f: &std::fs::File, p: &PathBuf| named(f.try_clone().unwrap(), p);
    let absent = answer(&file, &with_separator(&x)).expect_err("a file is not what `x/` names");
    assert_eq!(absent.kind(), io::ErrorKind::NotFound, "{absent:?}");
    answer(&file, &host(&x)).expect("without the separator the file answers");
    answer(&directory, &with_separator(&y)).expect("the open directory is what `y/` names");
}

/// The stat comparison applies the trailing-separator rule to the metadata it read.
///
/// Mutant: the rule dropped from `stamp_of`.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_applies_the_separator_rule_to_the_metadata() {
    use super::identity::stamp_of;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let born = |_: &std::fs::Metadata| Ok(std::time::UNIX_EPOCH);

    let file_meta = std::fs::metadata(&file).unwrap();
    let absent = stamp_of(&file_meta, &with_separator(&file), born).expect_err("a file is not what `file/` names");
    assert_eq!(absent.kind(), io::ErrorKind::NotFound, "{absent:?}");
    stamp_of(&file_meta, &host(&file), born).expect("without the separator the file answers");
    let dir_meta = std::fs::metadata(dir.path()).unwrap();
    stamp_of(&dir_meta, &with_separator(dir.path()), born).expect("a directory is what the separator names");
}

/// `same_file` answers `NotFound` for a path that names nothing whatever the other one fails with, in
/// either order. The other one fails to open, has no Win32 string (Windows' relative `tool.`), or
/// (Windows' `NUL`) opens and has no file id.
///
/// Mutant: the first path's error returned before the second is looked at.
#[skuld::test]
fn host_filesystem_same_file_answers_absence_in_either_order() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    #[cfg(windows)]
    let failing = {
        let nul = std::path::Path::new(r"\\.\NUL");
        let no_share = std::path::Path::new(r"\\localhost\cosca-no-such-share\x");
        [
            host(nul),
            with_separator(nul),
            host(no_share),
            host(std::path::Path::new("tool.")),
        ]
    };
    #[cfg(unix)]
    let failing = {
        let looped = dir.path().join("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        [host(&looped)]
    };
    let fs = HostFilesystem;

    for failing in &failing {
        let alone = fs.same_file(failing, failing).unwrap_err();
        assert_ne!(alone.kind(), io::ErrorKind::NotFound, "{failing:?}: {alone:?}");
        for absent in [host(&dir.path().join("missing")), with_separator(&file)] {
            for (a, b) in [(failing, &absent), (&absent, failing)] {
                let e = fs.same_file(a, b).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::NotFound, "{a:?}, {b:?}: {e:?}");
            }
        }
    }
}

/// `same_file` answers a first path that names nothing at once: the second path is not opened, so
/// one on a dead server is not waited for.
///
/// Mutant: the early return dropped.
#[cfg(any(windows, target_os = "linux", target_os = "android"))]
#[skuld::test]
fn same_file_answers_a_first_absent_path_before_it_opens_the_second() {
    use super::identity::same_file_pinned_with;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let second_reached = std::cell::Cell::new(false);

    let e = same_file_pinned_with(&host(&dir.path().join("missing")), &host(&file), || {
        second_reached.set(true)
    })
    .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e:?}");
    assert!(!second_reached.get(), "the second path was opened");
}

/// The stat comparison answers a first path that names nothing at once: the second is not read.
///
/// Mutant: the early return dropped.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_answers_a_first_absent_path_before_it_reads_the_second() {
    use super::identity::same_file_by_stat_with;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let second_reached = std::cell::Cell::new(false);

    let e = same_file_by_stat_with(&host(&dir.path().join("missing")), &host(&file), || {
        second_reached.set(true)
    })
    .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e:?}");
    assert!(!second_reached.get(), "the second path was read");
}

/// The stat comparison answers absence in either order, as `same_file` does.
///
/// Mutant: `a`'s error returned before `b` is read.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_answers_absence_in_either_order() {
    use super::identity::same_file_by_stat;

    let dir = tempfile::tempdir().unwrap();
    let looped = dir.path().join("loop");
    std::os::unix::fs::symlink(&looped, &looped).unwrap();
    let (looped, missing) = (host(&looped), host(&dir.path().join("missing")));

    for (a, b) in [(&looped, &missing), (&missing, &looped)] {
        let e = same_file_by_stat(a, b).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{a:?}, {b:?}: {e:?}");
    }
}

/// `HostFilesystem` answers for a directory the test creates.
///
/// Mutants: `is_file` and `is_dir` swapped; an absent path reported as an error; `same_file`
/// comparing spellings instead of identity.
#[skuld::test]
fn host_filesystem_probes_a_temp_directory() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let (dir_p, file_p) = (host(dir.path()), host(&file));
    let fs = HostFilesystem;

    assert!(fs.is_file(&file_p).unwrap());
    assert!(!fs.is_dir(&file_p).unwrap());
    assert!(fs.is_dir(&dir_p).unwrap());
    assert!(!fs.is_file(&dir_p).unwrap());

    // Absent: nothing there, a non-directory in the path, and (Windows) a name no filesystem takes.
    let mut gone = vec![
        host(&dir.path().join("missing")),
        host(&dir.path().join("missing").join("x")),
        host(&file.join("below")),
    ];
    // `|` is not a Windows name character (INVALID_NAME); on Unix it is an ordinary one.
    gone.extend(cfg!(windows).then(|| host(&dir.path().join("bad|name"))));
    for p in &gone {
        assert!(!fs.is_file(p).unwrap(), "{p:?}");
        assert!(!fs.is_dir(p).unwrap(), "{p:?}");
    }

    // Identity, not spelling: `dir/./file` is the same file as `dir/file`.
    let dotted = host(&dir.path().join(".").join("file"));
    assert_ne!(dotted, file_p);
    assert!(fs.same_file(&dotted, &file_p).unwrap());
    assert!(!fs.same_file(&file_p, &dir_p).unwrap());
    assert_eq!(
        fs.same_file(&file_p, &host(&dir.path().join("missing")))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );

    // `canonical` resolves the path, not echoes it: `dir/./file` and `dir/file` canonicalise alike,
    // and the Windows `\\?\` prefix `std` adds does not leak.
    let canonical = fs.canonical(&dotted).unwrap();
    assert_ne!(canonical, dotted);
    assert_eq!(canonical, fs.canonical(&file_p).unwrap());
    let std_canonical = std::fs::canonicalize(&file).unwrap();
    #[cfg(windows)]
    {
        let verbatim = std_canonical.to_str().unwrap();
        let plain = verbatim
            .strip_prefix(r"\\?\")
            .expect("std canonicalises to a verbatim path");
        assert_eq!(canonical, PathBuf::parse(plain).unwrap());
        assert!(!canonical.to_str().unwrap().starts_with(r"\\?\"), "{canonical:?}");
    }
    #[cfg(unix)]
    assert_eq!(canonical, host(&std_canonical));
    // An absent path has no canonical form.
    assert_eq!(
        fs.canonical(&host(&dir.path().join("missing"))).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

/// A Windows path reaches `std` as the string that names what its names spell: `dir\tool.` is the
/// file `tool.`, which is absent beside `tool`. A path with no such string is an error, not
/// absence.
///
/// Mutant: `HostFilesystem` hands `std` the stored text, which Win32 reads as `dir\tool`.
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_probes_what_the_path_names() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool"), b"").unwrap();
    let fs = HostFilesystem;

    assert!(fs.is_file(&host(&dir.path().join("tool"))).unwrap());
    let dotted = host(&dir.path().join("tool."));
    assert!(!fs.is_file(&dotted).unwrap(), "{dotted:?}");
    assert!(!fs.is_dir(&dotted).unwrap(), "{dotted:?}");

    let relative = PathBuf::parse("tool.").unwrap();
    assert_eq!(fs.is_file(&relative).unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

/// A relative Windows path whose name ends in a dot or a space has no string that names what it
/// spells (`to_std_path` refuses it), so every question is `InvalidInput`, not absence.
///
/// Mutant: `HostFilesystem` answering `Ok(false)` for such a path.
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_refuses_a_relative_name_with_a_trailing_dot_or_space() {
    let dir = tempfile::tempdir().unwrap();
    let fs = HostFilesystem;
    let here = host(dir.path());
    let invalid = io::ErrorKind::InvalidInput;
    for q in [
        "tool.", "tool ", "C:tool.", r"\tool.", r"a\b.", "tool..", r"a.\b", r"C:a.\b",
    ] {
        let q = PathBuf::parse(q).unwrap();
        assert_eq!(fs.is_file(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.is_dir(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.canonical(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.same_file(&q, &here).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.same_file(&here, &q).unwrap_err().kind(), invalid, "{q:?}");
    }
}

/// A name holding NUL is `InvalidInput` from every question, never absence: no filesystem stores
/// it, and the error has no OS code for `is_absence` to read.
///
/// Mutants: `HostFilesystem` answering `Ok(false)` for it; `canonical` or `same_file` mapping it to
/// `NotFound`.
#[skuld::test]
fn host_filesystem_refuses_a_name_holding_nul() {
    let dir = tempfile::tempdir().unwrap();
    let fs = HostFilesystem;
    let here = host(dir.path());
    let invalid = io::ErrorKind::InvalidInput;
    #[cfg(windows)]
    let bad = [PathBuf::parse("C:\\a\0b").unwrap(), PathBuf::parse("a\0").unwrap()];
    #[cfg(unix)]
    let bad = ["/a\0b", "\0"].map(crate::posix::PathBuf::from);
    for q in bad {
        assert_eq!(fs.is_file(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.is_dir(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.canonical(&q).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.same_file(&q, &here).unwrap_err().kind(), invalid, "{q:?}");
        assert_eq!(fs.same_file(&here, &q).unwrap_err().kind(), invalid, "{q:?}");
    }
}

/// An error that is not absence never has the kind `NotFound`, whatever `std` calls it: an
/// unreachable server or share (`ERROR_BAD_NETPATH`, `ERROR_BAD_NET_NAME`) may only be unreachable
/// for now. The OS error stays inside (`get_ref`). Checked for every OS code, so a sibling that
/// `std` maps to `NotFound` is caught too.
///
/// Mutants: `canonical` and `same_file` passing such an error through unchanged; a mapping that
/// turns every `NotFound`-kind error into absence.
#[skuld::test]
fn host_filesystem_does_not_say_absence_for_what_is_not() {
    for code in 1..=65535 {
        let raw = io::Error::from_raw_os_error(code);
        let absent = is_absence(&raw);
        let mapped = absence_as_not_found(raw);
        assert_eq!(mapped.kind() == io::ErrorKind::NotFound, absent, "code {code}");
        if mapped.raw_os_error().is_none() {
            let source = mapped.get_ref().and_then(|e| e.downcast_ref::<io::Error>());
            assert_eq!(source.and_then(io::Error::raw_os_error), Some(code), "code {code}");
        }
    }
    #[cfg(windows)]
    for code in [53, 67] {
        let kind = absence_as_not_found(io::Error::from_raw_os_error(code)).kind();
        assert_ne!(kind, io::ErrorKind::NotFound, "code {code}");
    }
}

/// A share that cannot be reached is an `Err` from every question, never `Ok(false)` and never
/// `NotFound`. `localhost` resolves without network traffic, and a share it does not hold is
/// `ERROR_BAD_NET_NAME` (or `ERROR_BAD_NETPATH` where no server answers).
///
/// Mutant: `is_file`, `is_dir`, `canonical` or `same_file` keeping `std`'s `NotFound` kind for it.
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_does_not_take_an_unreachable_share_for_absence() {
    let share = PathBuf::parse(r"\\localhost\cosca-no-such-share\x").unwrap();
    let here = host(&std::env::current_dir().unwrap());
    let fs = HostFilesystem;
    let not_absence = |what: &str, r: io::Result<bool>| {
        let e = r.expect_err(what);
        assert_ne!(e.kind(), io::ErrorKind::NotFound, "{what}: {e:?}");
    };
    not_absence("is_file", fs.is_file(&share));
    not_absence("is_dir", fs.is_dir(&share));
    assert_ne!(fs.canonical(&share).unwrap_err().kind(), io::ErrorKind::NotFound);
    not_absence("same_file", fs.same_file(&here, &share));
    not_absence("same_file", fs.same_file(&share, &here));
}

/// The empty path is `InvalidInput` on Windows (no string names it) and absent on Unix, from every
/// question.
///
/// Mutant: a host that answers one question differently from the others.
#[skuld::test]
fn host_filesystem_reads_the_empty_path_per_os() {
    let (empty, here) = (PathBuf::new(), host(&std::env::current_dir().unwrap()));
    let fs = HostFilesystem;
    #[cfg(windows)]
    {
        let invalid = io::ErrorKind::InvalidInput;
        assert_eq!(fs.is_file(&empty).unwrap_err().kind(), invalid);
        assert_eq!(fs.is_dir(&empty).unwrap_err().kind(), invalid);
        assert_eq!(fs.canonical(&empty).unwrap_err().kind(), invalid);
        assert_eq!(fs.same_file(&empty, &here).unwrap_err().kind(), invalid);
        assert_eq!(fs.same_file(&here, &empty).unwrap_err().kind(), invalid);
    }
    #[cfg(unix)]
    {
        let not_found = io::ErrorKind::NotFound;
        assert!(!fs.is_file(&empty).unwrap());
        assert!(!fs.is_dir(&empty).unwrap());
        assert_eq!(fs.canonical(&empty).unwrap_err().kind(), not_found);
        assert_eq!(fs.same_file(&empty, &here).unwrap_err().kind(), not_found);
        assert_eq!(fs.same_file(&here, &empty).unwrap_err().kind(), not_found);
    }
}

/// A link canonicalises to its target, and is the same file as it.
///
/// Mutant: `canonical` returning its argument.
#[cfg(unix)]
#[skuld::test]
fn host_filesystem_follows_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    let link = dir.path().join("link");
    std::fs::write(&file, b"").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let fs = HostFilesystem;

    assert!(fs.is_file(&host(&link)).unwrap());
    assert!(fs.same_file(&host(&link), &host(&file)).unwrap());
    assert_eq!(
        fs.canonical(&host(&link)).unwrap(),
        host(&std::fs::canonicalize(&file).unwrap())
    );
}

/// An executable the caller may not read, and another file.
#[cfg(unix)]
fn unreadable_tool(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let (tool, other) = (dir.join("tool"), dir.join("other"));
    std::fs::write(&tool, b"").unwrap();
    std::fs::write(&other, b"").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o111)).unwrap();
    (host(&tool), host(&other))
}

/// `same_file` needs no access to the data: a file the caller may execute but not read is `Ok`, as
/// it is for `is_file`. On Linux and Android that is the `O_PATH` open; elsewhere nothing is opened.
///
/// Mutant: `same_file` opens the paths for reading (`EACCES`).
#[cfg(unix)]
#[skuld::test]
fn host_filesystem_same_file_needs_no_read_access(#[fixture(non_root)] _non_root: &()) {
    let dir = tempfile::tempdir().unwrap();
    let (tool, other) = unreadable_tool(dir.path());
    let fs = HostFilesystem;

    assert!(fs.is_file(&tool).unwrap());
    assert!(fs.same_file(&tool, &tool).unwrap());
    assert!(!fs.same_file(&tool, &other).unwrap());
}

/// The comparison that macOS and the other non-Linux Unixes use, which runs on every Unix here so
/// that Linux CI covers it: it opens nothing, so an unreadable file and a FIFO are `Ok`.
///
/// The `same_file_by_stat_*` tests that read a real birth time need the temp directory's
/// filesystem to report one (`statx`, as CI's does); on one that does not they fail with
/// `Unsupported`.
///
/// Mutants: `same_file_by_stat` opening the paths for reading (`EACCES`, or a FIFO's wait for a
/// writer); answering `false` for one file.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_opens_nothing(#[fixture(non_root)] _non_root: &()) {
    use std::os::unix::ffi::OsStrExt;

    use super::identity::same_file_by_stat;

    let dir = tempfile::tempdir().unwrap();
    let (tool, other) = unreadable_tool(dir.path());
    assert!(same_file_by_stat(&tool, &tool).unwrap());
    assert!(!same_file_by_stat(&tool, &other).unwrap());

    let fifo = dir.path().join("fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    let fifo = host(&fifo);
    assert!(same_file_by_stat(&fifo, &fifo).unwrap());
    assert!(!same_file_by_stat(&fifo, &host(dir.path())).unwrap());
}

/// A change to a file's metadata between the two `stat`s does not make it two files: here a
/// `chmod`, which moves `ctime` (the loop runs until it has, since a clock tick can be coarser than
/// two calls) and leaves the birth time alone.
///
/// A delete and recreate that reuses an inode number is not tested: whether a filesystem reuses one,
/// and whether the new file's birth time differs from the old one's, is not under the test's control
/// (some filesystems never reuse one; a coarse clock can give both files one birth time), and a retry
/// loop for either has no bound that is not a guess.
///
/// Mutant: `same_file_by_stat` comparing `ctime`.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_ignores_ctime_changes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::identity::{same_file_by_stat, same_file_by_stat_with};

    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(&a, b"").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let (a_p, b_p) = (host(&a), host(&b));
    assert!(
        same_file_by_stat(&a_p, &b_p).unwrap(),
        "the control: no change, one file"
    );

    let ctime = |p: &std::path::Path| {
        let meta = std::fs::metadata(p).unwrap();
        (meta.ctime(), meta.ctime_nsec())
    };
    let same = same_file_by_stat_with(&a_p, &b_p, || {
        let before = ctime(&a);
        let mut mode = 0o600;
        while ctime(&a) == before {
            mode ^= 0o044;
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    });
    assert!(
        same.unwrap(),
        "the file's ctime changed between the two stats, and it is one file"
    );
}

/// A volume that reports no birth time makes `same_file_by_stat` an `Unsupported` error naming the
/// path, for one file and for two: the comparison is never weakened to `(st_dev, st_ino)`.
///
/// Mutant: a missing birth time read as a fixed time (`unwrap_or(UNIX_EPOCH)`) or dropped from the
/// comparison, which answers `Ok(true)` for one file.
#[cfg(unix)]
#[skuld::test]
fn same_file_by_stat_without_a_birth_time_is_unsupported() {
    use super::identity::same_file_by_stat_using;

    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(&a, b"").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let no_birth_time = |_: &std::fs::Metadata| Err(io::ErrorKind::Unsupported.into());

    for (x, y) in [(&a, &a), (&a, &b)] {
        let err = same_file_by_stat_using(&host(x), &host(y), || {}, no_birth_time)
            .expect_err("one file by (st_dev, st_ino) alone is not an answer");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(
            err.to_string().contains(&x.display().to_string()),
            "the error names the path: {err}"
        );
    }
}

/// `same_file` holds both files while it compares them: once each is open, no change to the paths
/// changes the answer, so an inode number freed by a delete cannot be reused by the other path in
/// between. Here two names of one file are both removed after the files are open, and the answer is
/// still `true`. Linux and Android only: elsewhere `same_file` compares by path (see
/// `same_file_by_stat_ignores_ctime_changes`).
///
/// Mutant: `same_file` that reads each file's identity by path, one after the other, without a
/// handle on the first.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[skuld::test]
fn host_filesystem_same_file_holds_both_files_while_comparing() {
    use super::identity::same_file_pinned_with;

    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(&a, b"").unwrap();
    std::fs::hard_link(&a, &b).unwrap();

    let same = same_file_pinned_with(&host(&a), &host(&b), || {
        std::fs::remove_file(&a).unwrap();
        std::fs::remove_file(&b).unwrap();
    });
    assert!(same.expect("the open files answer, whatever happened to their names"));
}

/// `same_file` does not wait for a writer on a FIFO.
///
/// Mutant: `same_file` opens the paths for reading, which blocks until a writer appears. The bound
/// for that hang is the suite's `slow-timeout` in `.config/nextest.toml`.
#[cfg(unix)]
#[skuld::test]
fn host_filesystem_same_file_does_not_block_on_a_fifo() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    let fifo = host(&fifo);
    let fs = HostFilesystem;

    assert!(fs.same_file(&fifo, &fifo).unwrap());
    assert!(!fs.same_file(&fifo, &host(dir.path())).unwrap());
}

/// `same_file` examines identity without data access or a share mode of its own: a file another
/// handle holds with share mode 0 is `Ok`, as it is for `is_file`.
///
/// Mutant: `same_file` opens the paths for reading, which a share-mode-0 holder refuses
/// (`ERROR_SHARING_VIOLATION`).
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_same_file_ignores_an_exclusive_holder() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let held = dir.path().join("held");
    let other = dir.path().join("other");
    std::fs::write(&held, b"").unwrap();
    std::fs::write(&other, b"").unwrap();
    let _holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&held)
        .unwrap();
    let (held, other) = (host(&held), host(&other));
    let fs = HostFilesystem;

    assert!(fs.is_file(&held).unwrap());
    assert!(fs.same_file(&held, &held).unwrap());
    assert!(!fs.same_file(&held, &other).unwrap());
}

/// Identity on Windows: a directory is a file for `same_file`, two names of one file are one file,
/// two files are two, and a missing path is `NotFound`.
///
/// Mutants: no `FILE_FLAG_BACKUP_SEMANTICS` (a directory cannot be opened); comparing the volume
/// only; comparing the file id only when the volume differs.
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_same_file_identifies_by_file_id() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    let link = dir.path().join("link");
    let other = dir.path().join("other");
    std::fs::write(&file, b"").unwrap();
    std::fs::write(&other, b"").unwrap();
    std::fs::hard_link(&file, &link).unwrap();
    let (dir_p, file_p, link_p, other_p) = (host(dir.path()), host(&file), host(&link), host(&other));
    let fs = HostFilesystem;

    assert!(fs.same_file(&dir_p, &dir_p).unwrap());
    assert!(!fs.same_file(&dir_p, &file_p).unwrap());
    assert!(fs.same_file(&file_p, &link_p).unwrap());
    assert!(!fs.same_file(&file_p, &other_p).unwrap());
    let missing = host(&dir.path().join("missing"));
    assert_eq!(
        fs.same_file(&file_p, &missing).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        fs.same_file(&missing, &file_p).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

/// For an object with no 128-bit file id, `same_file` is an `Unsupported` error naming the path,
/// the query's Win32 code inside.
///
/// Mutants: a fallback to `GetFileInformationByHandle`'s 64-bit index, which answers for the pipe
/// root (`Ok(true)`); `Ok(false)` when only the second path has no id; the query's error returned
/// as it is; the query's error converted through `From<windows::core::Error>`, whose code is the
/// `HRESULT`; `ERROR_INVALID_FUNCTION` left out of the codes that mean "no id"; the trailing-separator
/// rule returning its own metadata error for a device (`\\.\NUL\`).
#[cfg(windows)]
#[skuld::test]
fn host_filesystem_same_file_without_a_file_id_is_unsupported() {
    use std::error::Error as _;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let file = host(&file);
    // `FileIdInfo` fails on the pipe root with ERROR_INVALID_PARAMETER, and on a volume handle with
    // ERROR_INVALID_FUNCTION (measured on build 26100).
    let pipes = r"\\.\pipe\".to_owned();
    let volume = format!(r"\\.\{}", std::env::var("SystemDrive").unwrap());
    // `NUL` has neither an id (ERROR_INVALID_PARAMETER) nor metadata (ERROR_INVALID_FUNCTION).
    let (nul, nul_sep) = (r"\\.\NUL".to_owned(), r"\\.\NUL\".to_owned());
    let [pipes_p, volume_p, nul_p, nul_sep_p] = [&pipes, &volume, &nul, &nul_sep].map(|p| PathBuf::parse(p).unwrap());

    for (a, b, named, code) in [
        (&pipes_p, &pipes_p, &pipes, 87),
        (&file, &pipes_p, &pipes, 87),
        (&volume_p, &volume_p, &volume, 1),
        (&nul_p, &nul_p, &nul, 87),
        (&nul_sep_p, &nul_sep_p, &nul_sep, 1),
        (&file, &nul_sep_p, &nul_sep, 1),
    ] {
        let err = HostFilesystem
            .same_file(a, b)
            .expect_err("an object with no 128-bit id has no answer");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{a:?} {b:?}: {err}");
        assert!(
            err.to_string().contains(named.as_str()),
            "the error names {named}: {err}"
        );
        let os = err.source().and_then(|e| e.downcast_ref::<io::Error>());
        assert_eq!(os.and_then(io::Error::raw_os_error), Some(code), "{a:?} {b:?}: {err:?}");
    }
}

/// The Win32 codes of a `FileIdInfo` query that mean "no 128-bit id" become an `Unsupported` error
/// naming the path, the code inside; any other code passes through unchanged.
///
/// Mutants: `ERROR_NOT_SUPPORTED` (50, a WSL share) left out of the codes; the match widened to
/// another code, or to every code.
#[cfg(windows)]
#[skuld::test]
fn file_id_error_maps_only_the_no_id_codes_to_unsupported() {
    use std::error::Error as _;

    use super::identity::file_id_error;

    let path = std::path::Path::new(r"\\wsl.localhost\Ubuntu\proc");
    for code in [1, 50, 87] {
        let err = file_id_error(io::Error::from_raw_os_error(code), path);
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "code {code}: {err}");
        assert!(
            err.to_string().contains(&path.display().to_string()),
            "code {code}: the error names the path: {err}"
        );
        let os = err.source().and_then(|e| e.downcast_ref::<io::Error>());
        assert_eq!(os.and_then(io::Error::raw_os_error), Some(code), "code {code}: {err:?}");
    }
    // ERROR_ACCESS_DENIED.
    let err = file_id_error(io::Error::from_raw_os_error(5), path);
    assert_eq!(err.raw_os_error(), Some(5), "{err:?}");
}

/// `canonical` and `same_file` say absence as `NotFound`, as the `Filesystem` trait documents,
/// for every spelling of "nothing there": a missing leaf, a missing directory, a non-directory in
/// the path, and (Windows) a name no filesystem takes.
///
/// Mutants: `canonical` or `same_file` passing the raw error through (`ENOTDIR` is
/// `NotADirectory`; `ERROR_INVALID_NAME` is `InvalidInput`); mapping every error to `NotFound`.
#[skuld::test]
fn host_filesystem_reports_every_absence_as_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let file_p = host(&file);
    let mut gone = vec![
        host(&dir.path().join("missing")),
        host(&dir.path().join("missing").join("x")),
        host(&file.join("below")),
    ];
    // `|` is not a Windows name character (INVALID_NAME); on Unix it is an ordinary one.
    gone.extend(cfg!(windows).then(|| host(&dir.path().join("bad|name"))));
    let fs = HostFilesystem;

    for p in &gone {
        assert_eq!(
            fs.canonical(p).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "canonical {p:?}"
        );
        assert_eq!(
            fs.same_file(&file_p, p).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "same_file {p:?}"
        );
        assert_eq!(
            fs.same_file(p, &file_p).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "same_file {p:?}"
        );
    }
}
