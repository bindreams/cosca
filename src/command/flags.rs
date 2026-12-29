//! The creation-flag request a caller records on a [`Command`](crate::Command), and the one
//! function that turns it into the `dwCreationFlags` word cosca supplies to a Windows spawn.
//!
//! # What the composed word is, and is not
//!
//! `windows_spawn` returns the whole word `CreateProcessW` receives. It says what cosca asked for: no
//! predicate may read it as a fact about the child, with one argued exception: `ConsoleFacts::of`
//! reads the four bits that settle its console.
//!
//! # What the flags settle about the child's console
//!
//! Measured on Windows 11: a plain console-subsystem child joins the spawner's console;
//! `CREATE_NO_WINDOW` gives it a *windowless console of its own*; `DETACHED_PROCESS` gives it
//! none; `CREATE_NEW_CONSOLE` gives it a visible one, overriding a requested suppression, which is why
//! `new_console()` and `no_window()` are refused together.
//!
//! The reading is **one-directional**. A suppressing or detaching flag being present is enough
//! to know the child is not in this process's console. The converse is false: the image's
//! subsystem decides console membership too — a windows-subsystem image never attaches to its
//! spawner's console whatever the word says — and a child may free or reallocate its own console
//! after it starts. Nothing here describes whether a signal would be *delivered*; that is not
//! knowable from inside this process.

#[cfg(windows)]
use crate::containment::ContainRequest;
#[cfg(windows)]
use crate::error::Error;
#[cfg(windows)]
use windows::Win32::System::Console::HPCON;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, DEBUG_ONLY_THIS_PROCESS, DEBUG_PROCESS, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
};

/// What a caller asked for, recorded on the builder and validated at spawn.
///
/// Validation is deliberately not in the setters: a pairwise rule enforced there would give a
/// verdict that depends on builder call order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FlagsRequest {
    /// "Do not put a console window on the user's screen" — the one portable intent. Lowered to
    /// a creation flag on an ordinary Windows spawn, to a show-command on the consent-prompt
    /// elevation launch, and to nothing at all on Unix.
    pub no_window: bool,
    #[cfg(windows)]
    pub detached: bool,
    /// The child gets a console of its own with a visible window (`CREATE_NEW_CONSOLE`).
    #[cfg(windows)]
    pub new_console: bool,
    /// The pseudoconsole the child is attached to.
    #[cfg(windows)]
    pub pseudoconsole: Option<HPCON>,
    #[cfg(windows)]
    pub breakaway_from_job: bool,
    /// Whether the child leads a console process group of its own (`CREATE_NEW_PROCESS_GROUP`).
    /// `None` is "as containment decides": on for a contained spawn, off for an uncontained one and for a child
    /// on a pseudoconsole.
    #[cfg(windows)]
    pub process_group: Option<bool>,
    /// How the child is held until its `resume`, or `None` for a spawn that lets it run: set by
    /// `spawn_suspended_with` for the duration of the call, never by a caller. On Windows any
    /// suspension puts `CREATE_SUSPENDED` in the word for every containment shape, and `attach`
    /// does not resume.
    pub suspended: Option<crate::Suspension>,
    /// The raw hatch. `0` is indistinguishable from never calling `creation_flags`, which is
    /// correct: a zero word requests no bits, so there is nothing to refuse and nothing to emit.
    #[cfg(windows)]
    pub raw: u32,
}

/// Where a standard stream that inherits comes from.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InheritedStream {
    /// This process's own stream.
    Spawners,
    /// This process's own stream, or the new console's where that is a console's.
    SpawnersOrNewConsoles,
    /// The pseudoconsole's.
    Pseudoconsoles,
}

#[cfg(windows)]
impl FlagsRequest {
    pub(crate) fn inherited_stream(&self) -> InheritedStream {
        if self.pseudoconsole.is_some() {
            InheritedStream::Pseudoconsoles
        } else if self.new_console {
            InheritedStream::SpawnersOrNewConsoles
        } else {
            InheritedStream::Spawners
        }
    }
}

/// Everything cosca decided about a Windows spawn before it happens.
#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct WindowsSpawn {
    /// The complete word.
    pub creation_flags: u32,
}

/// A bit `creation_flags` refuses, and what to reach for instead.
#[cfg(windows)]
struct Reserved {
    bit: u32,
    name: &'static str,
    remedy: &'static str,
}

/// The reserved set, in ascending bit order so a multi-bit refusal reads in a stable sequence.
#[cfg(windows)]
fn reserved_table() -> [Reserved; 10] {
    [
        Reserved {
            bit: DEBUG_PROCESS.0,
            name: "DEBUG_PROCESS",
            remedy: "no replacement: it makes the spawner a debugger, and the child stops on debug \
                     events nothing here services, so wait()/wait_tree() would hang",
        },
        Reserved {
            bit: DEBUG_ONLY_THIS_PROCESS.0,
            name: "DEBUG_ONLY_THIS_PROCESS",
            remedy: "no replacement: same reason as DEBUG_PROCESS",
        },
        Reserved {
            bit: CREATE_SUSPENDED.0,
            name: "CREATE_SUSPENDED",
            remedy: "use spawn_suspended(): cosca suspends and resumes a contained root itself, so a \
                     caller's suspend would be resumed silently on a contained spawn and never \
                     resumed at all on an uncontained one",
        },
        Reserved {
            bit: DETACHED_PROCESS.0,
            name: "DETACHED_PROCESS",
            remedy: "use detached()",
        },
        Reserved {
            bit: CREATE_NEW_CONSOLE.0,
            name: "CREATE_NEW_CONSOLE",
            remedy: "use new_console()",
        },
        Reserved {
            bit: CREATE_NEW_PROCESS_GROUP.0,
            name: "CREATE_NEW_PROCESS_GROUP",
            remedy: "use new_process_group()",
        },
        Reserved {
            bit: CREATE_UNICODE_ENVIRONMENT.0,
            name: "CREATE_UNICODE_ENVIRONMENT",
            remedy: "no replacement: the environment block cosca hands the child is always UTF-16, and \
                     this bit says so",
        },
        Reserved {
            bit: EXTENDED_STARTUPINFO_PRESENT.0,
            name: "EXTENDED_STARTUPINFO_PRESENT",
            remedy: "no replacement: it announces a structure only cosca can supply",
        },
        Reserved {
            bit: CREATE_BREAKAWAY_FROM_JOB.0,
            name: "CREATE_BREAKAWAY_FROM_JOB",
            remedy: "use breakaway_from_job(), which also classifies the failure a forbidding \
                     ambient job produces",
        },
        Reserved {
            bit: CREATE_NO_WINDOW.0,
            name: "CREATE_NO_WINDOW",
            remedy: "use no_window()",
        },
    ]
}

/// The reserved bits present in `raw`, in ascending bit order.
#[cfg(windows)]
fn reserved_bits_in(raw: u32) -> Vec<Reserved> {
    let mut hits: Vec<Reserved> = reserved_table().into_iter().filter(|r| raw & r.bit != 0).collect();
    hits.sort_by_key(|r| r.bit);
    hits
}

/// Compose the `dwCreationFlags` word for this spawn, and refuse the combinations cosca cannot honour.
///
/// Pure: `contain`, `flags` and `is_root` are all recorded state, so the verdict never depends on
/// process state that could change between the reading and the spawn. Every rule that *does* need
/// to know about the ambient job is a post-failure classifier instead.
#[cfg(windows)]
pub(crate) fn windows_spawn(
    contain: &ContainRequest,
    flags: FlagsRequest,
    is_root: bool,
) -> Result<WindowsSpawn, Error> {
    let offending = reserved_bits_in(flags.raw);
    if !offending.is_empty() {
        let named = offending
            .iter()
            .map(|r| format!("{} ({})", r.name, r.remedy))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(Error::Unsupported {
            op: "creation_flags".into(),
            platform: "windows",
            detail: format!("creation flags cosca manages itself cannot be set through the raw hatch: {named}"),
            source: None,
        });
    }

    // Pure, so there is no staleness to race: both operands are recorded on the builder. For a
    // NESTED contained spawn cosca's containment IS "the child inherits the ancestor's job", and
    // breaking away leaves it while `Containment::Delegated` still claims the root will tear it
    // down — a report that is simply false. A root contained spawn is arguably safe, but making
    // the verdict depend on root-ness would mean the identical `Command` succeeds in one process
    // and fails in a nested one.
    if flags.breakaway_from_job && contain.mode.is_some() {
        return Err(Error::Unsupported {
            op: "breakaway_from_job() with contain()".into(),
            platform: "windows",
            detail: "cosca's containment is a job object the child must be inside for the tree \
                     teardown it reports to be true, and a nested contained spawn's containment IS \
                     inheriting the ancestor's job. Drop one of the two."
                .into(),
            source: None,
        });
    }

    if flags.new_console && (flags.no_window || flags.detached) {
        let other = if flags.no_window { "no_window()" } else { "detached()" };
        return Err(Error::Unsupported {
            op: format!("new_console() with {other}"),
            platform: "windows",
            detail: format!(
                "new_console() gives the child a console with a visible window, which {other} \
                 asks the child not to have. Drop one of the two."
            ),
            source: None,
        });
    }

    if flags.pseudoconsole.is_some() && (flags.new_console || flags.detached) {
        let other = if flags.new_console {
            "new_console()"
        } else {
            "detached()"
        };
        return Err(Error::Unsupported {
            op: format!("pseudoconsole() with {other}"),
            platform: "windows",
            detail: format!(
                "pseudoconsole() attaches the child to the caller's pseudoconsole, and {other} \
                 asks for a different console or none. Drop one of the two."
            ),
            source: None,
        });
    }

    let setup = crate::containment::dispatch::windows_contain_setup(contain, is_root);
    // A Windows spawn builds a UTF-16 environment block and a `STARTUPINFOEXW`, always.
    let mut creation_flags = flags.raw | CREATE_UNICODE_ENVIRONMENT.0 | EXTENDED_STARTUPINFO_PRESENT.0;
    // Containment's mechanisms do not read this bit. On a pseudoconsole the default is off: the child is on another
    // console, so no direct Ctrl+Break needs the group, and its leader ignores the Ctrl+C typed there.
    let default_group = setup.default_group && flags.pseudoconsole.is_none();
    if flags.process_group.unwrap_or(default_group) {
        creation_flags |= CREATE_NEW_PROCESS_GROUP.0;
    }
    // A pseudoconsole has no window to suppress.
    if flags.no_window && flags.pseudoconsole.is_none() {
        creation_flags |= CREATE_NO_WINDOW.0;
    }
    if flags.detached {
        creation_flags |= DETACHED_PROCESS.0;
    }
    if flags.new_console {
        creation_flags |= CREATE_NEW_CONSOLE.0;
    }
    // Emitted from the request alone. The flag is a documented no-op when this process is in no
    // job, so omitting it on a "not in a job" reading buys nothing and costs the caller's request
    // if the reading goes stale before the spawn.
    if flags.breakaway_from_job {
        creation_flags |= CREATE_BREAKAWAY_FROM_JOB.0;
    }
    if setup.suspend_root || flags.suspended.is_some() {
        creation_flags |= CREATE_SUSPENDED.0;
    }
    Ok(WindowsSpawn { creation_flags })
}

/// Classify a Windows spawn-syscall failure. Pure — the OS's error and the ambient job's verdict
/// are both parameters — so every arm is unit-testable without the OS producing the configuration.
///
/// It runs on the error path of a spawn SYSCALL and nowhere else. Everything above a syscall
/// (stdio resolution, executable resolution, handle-inherit calls, the attribute list, the
/// post-spawn attach) can fail access-denied for reasons that have nothing to do with a breakaway
/// request, and the soundness argument below holds only for the error the spawn call itself
/// returned.
///
/// **Why naming the request is sound.** With a forbidding ambient job, an emitted
/// `CREATE_BREAKAWAY_FROM_JOB` *guarantees* an access-denied failure, so the request is a
/// sufficient cause of the failure the caller just got — honest even if the image's own ACL would
/// also have denied the spawn, since fixing the named cause is necessary either way.
///
/// **Why the message claims only FIRST.** Measured: the breakaway denial is evaluated before the
/// image is resolved — a spawn of a path that does not exist, inside a forbidding job, fails
/// access-denied rather than file-not-found. So a genuine "no such program" is masked, and the
/// detail says what was measured and stops there.
///
/// `err` carries the bare Win32 code.
#[cfg(windows)]
pub(crate) fn classify_spawn_denial(
    err: Error,
    flags: FlagsRequest,
    job: crate::containment::windows::JobBreakaway,
) -> Error {
    use crate::containment::windows::JobBreakaway;
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    if !flags.breakaway_from_job {
        return err;
    }
    let Error::Io(io) = err else {
        return err;
    };
    // Never assert a cause the process just measured to be false, or could not measure at all.
    if io.raw_os_error() != Some(ERROR_ACCESS_DENIED.0 as i32) || job != JobBreakaway::Forbidden {
        return Error::Io(io);
    }
    Error::Containment {
        detail: "the spawn was refused with ACCESS_DENIED, and this process's job object sets \
                 neither JOB_OBJECT_LIMIT_BREAKAWAY_OK nor JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, \
                 so it forbids the breakaway_from_job() this spawn requested. Windows evaluates \
                 that check before it resolves the image, so this is the FIRST thing refused and \
                 not necessarily the only problem: dropping the request may reveal a different \
                 failure rather than making the spawn work. Only whoever created that job can \
                 permit breakaway — and if this process was itself spawned by cosca with \
                 contain(), the job is cosca's own, which sets neither limit and whose limits a \
                 member process cannot relax."
            .into(),
        source: Some(Error::io_cause(io)),
    }
}

/// The one impure adapter, called at the Windows spawn syscall and nowhere else.
///
/// The probe therefore runs on every failed Windows spawn syscall, not only breakaway ones. That
/// is deliberate: two syscalls on an already-failing spawn are irrelevant, and gating the probe
/// would move part of the decision out of the pure function above and into untested glue.
#[cfg(windows)]
pub(crate) fn classify_spawn_syscall_error(err: Error, flags: FlagsRequest) -> Error {
    classify_spawn_denial(err, flags, crate::containment::windows::probe_job_breakaway())
}

#[cfg(all(test, windows))]
#[path = "flags_tests.rs"]
pub(crate) mod flags_tests;
