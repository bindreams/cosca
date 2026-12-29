//! Truth tables for the composed creation-flag word. Pure: nothing here spawns anything, so
//! every rule is pinned across the whole request space rather than at the shapes a live spawn
//! happens to take.
#![cfg(windows)]

use windows::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, DEBUG_ONLY_THIS_PROCESS, DEBUG_PROCESS, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    IDLE_PRIORITY_CLASS,
};

use super::{windows_spawn, FlagsRequest};
use crate::containment::{ContainMode, ContainRequest, Nesting};
use crate::error::Error;

pub(crate) fn uncontained() -> ContainRequest {
    ContainRequest {
        mode: None,
        nesting: Nesting::Mark,
    }
}

pub(crate) fn contained() -> ContainRequest {
    ContainRequest {
        mode: Some(ContainMode::Strongest),
        nesting: Nesting::Mark,
    }
}

/// The two bits every word has: the UTF-16 environment block and the `STARTUPINFOEXW` a spawn builds.
const STRUCTURAL: u32 = CREATE_UNICODE_ENVIRONMENT.0 | EXTENDED_STARTUPINFO_PRESENT.0;

/// The word a spawn of this shape composes: the one source the other test modules take theirs from.
pub(crate) fn word(contain: &ContainRequest, flags: FlagsRequest, is_root: bool) -> u32 {
    windows_spawn(contain, flags, is_root)
        .expect("this request shape is allowed")
        .creation_flags
}

fn refusal(flags: FlagsRequest) -> String {
    match windows_spawn(&uncontained(), flags, false) {
        Ok(w) => panic!("expected a refusal, got the word {:#x}", w.creation_flags),
        Err(Error::Unsupported { detail, .. }) => detail,
        Err(other) => panic!("expected Unsupported, got {other:?}"),
    }
}

/// A caller's raw word reaches an uncontained spawn untouched, beside the two structural bits.
///
/// Mutants: a structural bit is left out; an uncontained spawn gets a bit of containment's.
#[skuld::test]
fn an_uncontained_request_carries_only_the_callers_flags_and_the_structural_bits() {
    let flags = FlagsRequest {
        raw: IDLE_PRIORITY_CLASS.0,
        ..Default::default()
    };
    assert_eq!(
        word(&uncontained(), flags, false),
        IDLE_PRIORITY_CLASS.0 | STRUCTURAL,
        "an uncontained spawn supplies nothing else of its own"
    );
}

/// The containment decision and the caller's intent are ORed, not chosen between: a `Strongest`
/// root keeps its suspend and its process group while also getting the caller's suppression.
#[skuld::test]
fn contained_root_flags_and_caller_flags_compose() {
    let flags = FlagsRequest {
        no_window: true,
        ..Default::default()
    };
    assert_eq!(
        word(&contained(), flags, true),
        CREATE_SUSPENDED.0 | CREATE_NEW_PROCESS_GROUP.0 | CREATE_NO_WINDOW.0 | STRUCTURAL,
    );
}

/// Both intents are emitted; neither normalizes the other away. Measured: a child with both
/// behaves as detached, and cosca reports what it asked for rather than second-guessing it.
#[skuld::test]
fn detached_and_no_window_both_appear() {
    let flags = FlagsRequest {
        detached: true,
        no_window: true,
        ..Default::default()
    };
    let w = word(&uncontained(), flags, false);
    assert_eq!(w, DETACHED_PROCESS.0 | CREATE_NO_WINDOW.0 | STRUCTURAL);
}

/// `new_console()` puts `CREATE_NEW_CONSOLE` in the word beside what containment
/// supplies: a contained root keeps its suspend and its group.
#[skuld::test]
fn a_new_console_request_emits_the_bit_beside_containments_own() {
    let flags = FlagsRequest {
        new_console: true,
        ..Default::default()
    };
    assert_eq!(
        word(&uncontained(), flags, false),
        CREATE_NEW_CONSOLE.0 | STRUCTURAL,
        "uncontained"
    );
    assert_eq!(
        word(&contained(), flags, true),
        CREATE_NEW_CONSOLE.0 | CREATE_SUSPENDED.0 | CREATE_NEW_PROCESS_GROUP.0 | STRUCTURAL,
        "contained root"
    );
}

/// A console of its own that is visible cannot also be hidden or absent: the spawn is refused, naming
/// both setters, whichever order they were called in (the verdict is on the recorded state).
#[skuld::test]
fn a_new_console_request_is_refused_with_no_window_or_detached() {
    for (other, name) in [
        (
            FlagsRequest {
                no_window: true,
                ..Default::default()
            },
            "no_window()",
        ),
        (
            FlagsRequest {
                detached: true,
                ..Default::default()
            },
            "detached()",
        ),
    ] {
        let detail = refusal(FlagsRequest {
            new_console: true,
            ..other
        });
        assert!(detail.contains("new_console()"), "{detail}");
        assert!(detail.contains(name), "{detail}");
        crate::error::assert_detail_is_not_hard_wrapped(&detail);
    }
}

/// The raw hatch points a caller who passed `CREATE_NEW_CONSOLE` at the setter that now exists.
#[skuld::test]
fn the_raw_new_console_refusal_names_the_setter() {
    let detail = refusal(FlagsRequest {
        raw: CREATE_NEW_CONSOLE.0,
        ..Default::default()
    });
    assert!(detail.contains("use new_console()"), "{detail}");
}

/// The child's group is in a console of its own, so the default stop takes the proxy and not the
/// direct send: the fact is read from the composed word.
#[skuld::test]
fn a_new_console_child_is_recorded_as_on_a_console_of_its_own() {
    use crate::containment::windows::ConsoleFacts;

    let flags = FlagsRequest {
        new_console: true,
        ..Default::default()
    };
    let facts = ConsoleFacts::of(word(&contained(), flags, true), None, true);
    assert!(facts.own_console);
    assert!(facts.group);
}

/// A command on a pseudoconsole that no test opened: never spawn it.
fn on_a_pseudoconsole() -> crate::Command {
    let mut cmd = crate::test_child::command(crate::test_child::Console::Asked);
    // SAFETY: the command is never spawned.
    unsafe { cmd.pseudoconsole(std::ptr::without_provenance_mut(0x1129)) };
    cmd
}

/// `new_console()` and `detached()` each ask for another console than the pseudoconsole: the word is refused,
/// naming both setters, whichever was called first.
///
/// Mutants: one of the two is not refused.
#[skuld::test]
fn a_pseudoconsole_request_is_refused_with_new_console_or_detached() {
    type Setter = fn(&mut crate::Command) -> &mut crate::Command;
    let setters: [(&str, Setter); 2] = [
        ("new_console()", |cmd| cmd.new_console()),
        ("detached()", |cmd| cmd.detached()),
    ];
    for (name, set) in setters {
        let mut before = crate::test_child::command(crate::test_child::Console::Asked);
        set(&mut before);
        // SAFETY: the command is never spawned.
        unsafe { before.pseudoconsole(std::ptr::without_provenance_mut(0x1129)) };
        let mut after = on_a_pseudoconsole();
        set(&mut after);
        for cmd in [before, after] {
            let detail = refusal(*cmd.flags_request());
            assert!(detail.contains("pseudoconsole()"), "{detail}");
            assert!(detail.contains(name), "{detail}");
            crate::error::assert_detail_is_not_hard_wrapped(&detail);
        }
    }
}

/// A pseudoconsole adds no bit, `no_window()` adds none beside it, and containment adds its suspend but no process
/// group, which only `new_process_group(true)` gives.
///
/// Mutants: `CREATE_NO_WINDOW` is emitted; the group follows containment; the setter is ignored.
#[skuld::test]
fn a_pseudoconsole_request_adds_no_console_bit_and_no_group() {
    let mut cmd = on_a_pseudoconsole();
    cmd.no_window();
    let flags = *cmd.flags_request();
    assert_eq!(word(&uncontained(), flags, false), STRUCTURAL, "uncontained");
    assert_eq!(
        word(&contained(), flags, true),
        CREATE_SUSPENDED.0 | STRUCTURAL,
        "contained root"
    );
    assert_eq!(word(&contained(), flags, false), STRUCTURAL, "nested");
    cmd.new_process_group(true);
    assert_eq!(
        word(&uncontained(), *cmd.flags_request(), false),
        CREATE_NEW_PROCESS_GROUP.0 | STRUCTURAL,
        "a group asked for"
    );
}

/// The breakaway bit is emitted from the request alone, never from a reading of the ambient job:
/// a probe taken before the spawn could go stale in the gap, and omitting the bit would silently
/// leave the child in a job the caller asked it to escape.
#[skuld::test]
fn a_breakaway_request_always_emits_the_bit() {
    let flags = FlagsRequest {
        breakaway_from_job: true,
        ..Default::default()
    };
    for is_root in [true, false] {
        let w = word(&uncontained(), flags, is_root);
        assert_ne!(
            w & CREATE_BREAKAWAY_FROM_JOB.0,
            0,
            "is_root={is_root} dropped the breakaway request"
        );
    }
}

/// An uncontained word does not depend on the root marker at all.
#[skuld::test]
fn an_uncontained_word_ignores_is_root() {
    let flags = FlagsRequest {
        no_window: true,
        raw: IDLE_PRIORITY_CLASS.0,
        ..Default::default()
    };
    assert_eq!(word(&uncontained(), flags, true), word(&uncontained(), flags, false),);
}

/// Every reserved bit is refused, and the refusal names the bit symbolically — a caller who
/// passed `0x0800_0000` should not have to look up which flag that was.
///
/// The list is written out here rather than read from the production table, so dropping a row
/// from that table fails this test instead of silently un-reserving a bit. The length equality
/// closes the other direction: a row ADDED to that table cannot land uncovered.
#[skuld::test]
fn each_reserved_bit_is_refused_by_name() {
    let reserved = [
        (DEBUG_PROCESS.0, "DEBUG_PROCESS"),
        (DEBUG_ONLY_THIS_PROCESS.0, "DEBUG_ONLY_THIS_PROCESS"),
        (CREATE_SUSPENDED.0, "CREATE_SUSPENDED"),
        (DETACHED_PROCESS.0, "DETACHED_PROCESS"),
        (CREATE_NEW_CONSOLE.0, "CREATE_NEW_CONSOLE"),
        (CREATE_NEW_PROCESS_GROUP.0, "CREATE_NEW_PROCESS_GROUP"),
        (CREATE_UNICODE_ENVIRONMENT.0, "CREATE_UNICODE_ENVIRONMENT"),
        (EXTENDED_STARTUPINFO_PRESENT.0, "EXTENDED_STARTUPINFO_PRESENT"),
        (CREATE_BREAKAWAY_FROM_JOB.0, "CREATE_BREAKAWAY_FROM_JOB"),
        (CREATE_NO_WINDOW.0, "CREATE_NO_WINDOW"),
    ];
    assert_eq!(
        reserved.len(),
        super::reserved_table().len(),
        "mirror every production reserved row here, or the new one ships untested"
    );
    for (bit, name) in reserved {
        let detail = refusal(FlagsRequest {
            raw: bit,
            ..Default::default()
        });
        assert!(detail.contains(name), "refusal for {bit:#x} must name {name}: {detail}");
    }
}

/// Two reserved bits at once name both, so a caller fixes one call instead of iterating through
/// a refusal per bit.
#[skuld::test]
fn several_reserved_bits_are_all_named() {
    let detail = refusal(FlagsRequest {
        raw: CREATE_SUSPENDED.0 | CREATE_NO_WINDOW.0,
        ..Default::default()
    });
    assert!(detail.contains("CREATE_SUSPENDED"), "{detail}");
    assert!(detail.contains("CREATE_NO_WINDOW"), "{detail}");
}

/// The two bits every spawn supplies structurally are themselves reserved, so a caller can
/// never set one and have it doubled — or clear one a spawn cannot do without.
#[skuld::test]
fn the_structural_bits_are_reserved() {
    for (bit, name) in [
        (CREATE_UNICODE_ENVIRONMENT.0, "CREATE_UNICODE_ENVIRONMENT"),
        (EXTENDED_STARTUPINFO_PRESENT.0, "EXTENDED_STARTUPINFO_PRESENT"),
    ] {
        let detail = refusal(FlagsRequest {
            raw: bit,
            ..Default::default()
        });
        assert!(detail.contains(name), "{detail}");
    }
}

/// The three containment shapes must not all record the same console facts: an uncontained spawn
/// leads no group, while both contained shapes do, and window suppression puts the group in a console
/// of its own. Asserted on the COMPOSED word, which is the only word any spawn path derives the facts
/// from.
#[skuld::test]
fn the_composed_word_records_different_console_facts_for_each_containment_shape() {
    use crate::containment::windows::ConsoleFacts;

    let none = FlagsRequest::default();
    let facts = |word| ConsoleFacts::of(word, None, true);
    assert_eq!(
        facts(word(&uncontained(), none, true)),
        ConsoleFacts {
            group: false,
            own_console: false,
            caller_had_console: true,
            elevated: false,
        },
        "an uncontained spawn passes no group flag, so it leads no group"
    );
    let on_our_console = ConsoleFacts {
        group: true,
        own_console: false,
        caller_had_console: true,
        elevated: false,
    };
    assert_eq!(
        facts(word(&contained(), none, true)),
        on_our_console,
        "a Strongest root spawns suspended into its own group"
    );
    assert_eq!(
        facts(word(&contained(), none, false)),
        on_our_console,
        "a nested spawn leads its own group too"
    );
    assert_eq!(
        facts(word(
            &contained(),
            FlagsRequest {
                no_window: true,
                ..Default::default()
            },
            true
        )),
        ConsoleFacts {
            own_console: true,
            ..on_our_console
        },
        "window suppression puts the child's group in a console of its own"
    );
}

/// The process-group bit is decided in one place, from the request: unset follows containment (on for
/// a contained spawn, root, nested or `TreeWalk`, off for an uncontained one), and a set request
/// overrides either way. Mutants: unset ignoring containment; the setter ignored for one containment
/// shape; a set request that also drops or adds `CREATE_SUSPENDED`.
#[skuld::test]
fn the_process_group_bit_follows_the_request_and_defaults_to_containment() {
    let treewalk = ContainRequest {
        mode: Some(ContainMode::TreeWalk),
        nesting: Nesting::Mark,
    };
    // (request, is_root, contained by default, suspended by containment)
    let shapes = [
        (uncontained(), false, false, false),
        (contained(), true, true, true),
        (contained(), false, true, false),
        (treewalk, true, true, false),
    ];
    for (contain, is_root, contained_by_default, suspended) in &shapes {
        for (process_group, group) in [(None, *contained_by_default), (Some(true), true), (Some(false), false)] {
            let flags = FlagsRequest {
                process_group,
                ..Default::default()
            };
            let w = word(contain, flags, *is_root);
            let shape = format!("{process_group:?} on {contain:?}, root {is_root}");
            assert_eq!(w & CREATE_NEW_PROCESS_GROUP.0 != 0, group, "the group bit: {shape}");
            assert_eq!(
                w & CREATE_SUSPENDED.0 != 0,
                *suspended,
                "containment's own bit: {shape}"
            );
        }
    }
}

// ===== breakaway: the pre-spawn rule and the post-failure classifier =====

use crate::containment::windows::JobBreakaway;

fn breakaway() -> FlagsRequest {
    FlagsRequest {
        breakaway_from_job: true,
        ..Default::default()
    }
}

/// `ERROR_ACCESS_DENIED` as the classifier sees it: the bare Win32 code.
const ACCESS_DENIED: i32 = windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32;

fn io_err(code: i32) -> Error {
    Error::Io(std::io::Error::from_raw_os_error(code))
}

/// Breaking away while contained is refused for a ROOT and a NESTED request alike, so the verdict
/// is order- and root-independent: making it depend on root-ness would mean the identical
/// `Command` succeeds in one process and fails in a nested one.
#[skuld::test]
fn breakaway_with_containment_is_refused() {
    for is_root in [true, false] {
        let err = windows_spawn(&contained(), breakaway(), is_root).expect_err("breakaway plus containment is refused");
        let Error::Unsupported { detail, .. } = &err else {
            panic!("is_root={is_root}: got {err:?}");
        };
        crate::error::assert_detail_is_not_hard_wrapped(detail);
    }
}

/// With a forbidding ambient job, an emitted breakaway bit GUARANTEES an access-denied
/// failure, so the request is a sufficient cause of the failure the caller just got.
///
/// The detail names the measured limit, the request, and the first-refusal qualifier. It must not
/// claim the request was the spawn's only problem: the breakaway check runs before the image is
/// resolved, so a genuine "no such program" is masked by it.
#[skuld::test]
fn a_forbidding_job_turns_access_denied_into_a_typed_containment_error() {
    let out = super::classify_spawn_denial(io_err(ACCESS_DENIED), breakaway(), JobBreakaway::Forbidden);
    let Error::Containment { detail, .. } = &out else {
        panic!("expected Containment, got {out:?}");
    };
    assert!(detail.contains("JOB_OBJECT_LIMIT_BREAKAWAY_OK"), "{detail}");
    assert!(detail.contains("breakaway_from_job()"), "{detail}");
    assert!(detail.contains("FIRST"), "{detail}");
    crate::error::assert_detail_is_not_hard_wrapped(detail);
    assert_eq!(
        crate::error::first_os_code(&out),
        Some(ACCESS_DENIED),
        "the refused spawn's error is the source"
    );
}

/// Measured (Windows 11 26100, 2026-08-18): a silent-breakaway job ACCEPTS the flag, so no
/// breakaway request can reach the classifier from such a job at all. The verdict exists solely
/// to stop that job being misread as `Forbidden`, whose message would be wrong about the world —
/// a silent-breakaway job does not forbid children from leaving, it removes them itself.
#[skuld::test]
fn the_silent_breakaway_verdict_keeps_the_raw_io_error() {
    let out = super::classify_spawn_denial(io_err(ACCESS_DENIED), breakaway(), JobBreakaway::SilentBreakaway);
    assert!(matches!(out, Error::Io(_)), "got {out:?}");
}

/// The typed variant must never assert a cause the process just measured to be false — nor
/// one it could not measure at all.
#[skuld::test]
fn a_contradicted_or_unmeasurable_probe_keeps_the_raw_io_error() {
    for job in [JobBreakaway::Permitted, JobBreakaway::NotInJob, JobBreakaway::Unknown] {
        let out = super::classify_spawn_denial(io_err(ACCESS_DENIED), breakaway(), job);
        assert!(matches!(out, Error::Io(_)), "{job:?}: got {out:?}");
    }
}

/// An unrelated failure code stays itself whatever the ambient job looks like.
#[skuld::test]
fn an_unrelated_failure_code_is_never_reclassified() {
    let not_found = windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.0 as i32;
    for job in [
        JobBreakaway::Forbidden,
        JobBreakaway::Permitted,
        JobBreakaway::SilentBreakaway,
        JobBreakaway::NotInJob,
        JobBreakaway::Unknown,
    ] {
        let out = super::classify_spawn_denial(io_err(not_found), breakaway(), job);
        assert!(matches!(out, Error::Io(_)), "{job:?}: got {out:?}");
    }
}

/// The classifier's opening `let-else` returns every non-`Io` error unchanged, in the one
/// configuration that would otherwise rewrite it — a breakaway request plus a forbidding job. A
/// broadening of that pattern would reclassify one error kind as another in silence.
#[skuld::test]
fn a_non_io_error_is_returned_unchanged() {
    let out = super::classify_spawn_denial(
        Error::Unsupported {
            op: "some op".into(),
            platform: "windows",
            detail: "some detail".into(),
            source: None,
        },
        breakaway(),
        JobBreakaway::Forbidden,
    );
    let Error::Unsupported {
        op, platform, detail, ..
    } = &out
    else {
        panic!("a non-Io error must pass through unchanged, got {out:?}");
    };
    assert_eq!(
        (op.as_str(), *platform, detail.as_str()),
        ("some op", "windows", "some detail")
    );
}

/// The other half: an access-denied spawn with NO breakaway request is never blamed on a job.
/// Without this, an unrelated denial would be rewritten into a containment error naming a flag
/// that was never submitted to anything.
#[skuld::test]
fn a_spawn_denial_without_a_breakaway_request_is_never_reclassified() {
    for job in [
        JobBreakaway::Forbidden,
        JobBreakaway::Permitted,
        JobBreakaway::SilentBreakaway,
        JobBreakaway::NotInJob,
        JobBreakaway::Unknown,
    ] {
        let out = super::classify_spawn_denial(io_err(ACCESS_DENIED), FlagsRequest::default(), job);
        assert!(matches!(out, Error::Io(_)), "{job:?}: got {out:?}");
    }
}

/// A suspended request adds `CREATE_SUSPENDED` to every containment shape, so the
/// child exists frozen however it is contained. A shape that drops it would run before the caller
/// could record its identity.
#[skuld::test]
fn suspended_request_adds_create_suspended_for_every_containment_shape() {
    let treewalk = ContainRequest {
        mode: Some(ContainMode::TreeWalk),
        nesting: Nesting::Mark,
    };
    let suspended = FlagsRequest {
        suspended: Some(crate::Suspension::StartSuspended),
        ..Default::default()
    };
    let shapes = [
        ("uncontained", uncontained(), false),
        ("strongest root", contained(), true),
        ("strongest nested member", contained(), false),
        ("treewalk root", treewalk, true),
        ("treewalk nested member", treewalk, false),
    ];
    for (name, contain, is_root) in shapes {
        let w = word(&contain, suspended, is_root);
        assert_ne!(w & CREATE_SUSPENDED.0, 0, "{name} must be created suspended");
    }
}

/// Without the request the word is exactly as before: an uncontained spawn is not suspended, and
/// a `TreeWalk` root is not either.
#[skuld::test]
fn no_suspended_request_leaves_the_word_without_create_suspended_unchanged() {
    let treewalk = ContainRequest {
        mode: Some(ContainMode::TreeWalk),
        nesting: Nesting::Mark,
    };
    assert_eq!(
        word(&uncontained(), FlagsRequest::default(), false) & CREATE_SUSPENDED.0,
        0
    );
    assert_eq!(word(&treewalk, FlagsRequest::default(), true) & CREATE_SUSPENDED.0, 0);
}

/// `CREATE_SUSPENDED` is the only bit a suspended request adds. In particular it adds no process
/// group, which would change the cooperative stop an uncontained child can be sent.
#[skuld::test]
fn suspended_request_adds_no_other_bit_so_the_console_facts_are_unchanged() {
    for (contain, is_root) in [(uncontained(), false), (contained(), true), (contained(), false)] {
        let plain = word(&contain, FlagsRequest::default(), is_root);
        let frozen = word(
            &contain,
            FlagsRequest {
                suspended: Some(crate::Suspension::StartSuspended),
                ..Default::default()
            },
            is_root,
        );
        assert_eq!(frozen & !CREATE_SUSPENDED.0, plain & !CREATE_SUSPENDED.0);
        assert_eq!(
            crate::containment::windows::ConsoleFacts::of(frozen, None, true),
            crate::containment::windows::ConsoleFacts::of(plain, None, true),
        );
    }
}

/// The raw hatch still refuses `CREATE_SUSPENDED`, and the refusal now points at the API that
/// does the job.
#[skuld::test]
fn create_suspended_is_still_refused_in_the_raw_hatch_and_the_remedy_names_spawn_suspended() {
    let detail = refusal(FlagsRequest {
        raw: CREATE_SUSPENDED.0,
        ..Default::default()
    });
    assert!(detail.contains("CREATE_SUSPENDED"), "{detail}");
    assert!(detail.contains("spawn_suspended"), "{detail}");
}
