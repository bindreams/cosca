//! How far a process has got in starting, read from its own memory through a handle the caller holds:
//! its PEB's loader pointer (`Ldr`), the `ProcessInitializing` bit of its `CrossProcessFlags`, and, once
//! those say it has finished, the console handle of its process parameters. Neither the PEB's tail nor
//! the parameters block is documented, so the layout is taken from public listings and pinned by the
//! tests that read real processes.
//!
//! A 32-bit process on a 64-bit host has two PEBs. Its start-up state is in the 32-bit one ([`Layout::X86`]):
//! the native one reads as finished while the 32-bit loader has not begun (measured).
//!
//! [`start_state`] takes the facts in an order, each in a read of its own, a later one only after an earlier
//! one has made it stable; it is the read the stop's proxy route decides whether the child had set its
//! console up by ([`Kernel::start_state`](super::kernel::Kernel::start_state)).
//!
//! The order is the child's own timeline, as measured (pinned by the tests): `Ldr` is null and the bit
//! clear before the loader begins; the loader sets the bit before it sets `Ldr`; `Ldr`, once set, stays
//! set; the bit, once cleared after it was set, is not set again; and the parameters block does not move
//! after the bit clears.
//! So no fact is read together with another, whose sampling order within one copy is not defined, and each
//! is read after the one that makes it stable: `Ldr` first; then the bit, which, read clear after `Ldr`
//! was seen set, means the start-up has finished; then the parameters pointer; then the console handle.

use std::ffi::c_void;
use std::io;
use std::mem::{offset_of, size_of};

use windows::Wdk::System::Threading::{ProcessBasicInformation, ProcessWow64Information};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows::Win32::System::Threading::{IsWow64Process2, PEB, PROCESS_BASIC_INFORMATION, RTL_USER_PROCESS_PARAMETERS};

use crate::error::{io_context, nt_io_error, win32_io_error};

/// `PEB.CrossProcessFlags`, a `ULONG` the `windows` crate leaves unnamed (`Reserved6`): 0x50 in the 64-bit
/// PEB (Vergilius Project `_PEB`, Windows 11 24H2 x64). Pinned by `peb_tests` (bit 0, `ProcessInJob`,
/// equals `IsProcessInJob`) and by the held-start test (the bit below is set inside the start-up).
const CROSS_PROCESS_FLAGS: usize = offset_of!(PEB, Reserved6);

/// `ProcessInitializing`, bit 1 of `CrossProcessFlags` (bit order: `phnt`, `ntpebteb.h`).
const PROCESS_INITIALIZING: u32 = 1 << 1;

/// `RTL_USER_PROCESS_PARAMETERS.ConsoleHandle`, the first of the pointers the `windows` crate leaves
/// unnamed (`Reserved2`): 0x10 in the 64-bit block. Pinned by `peb_tests`.
const CONSOLE_HANDLE: usize = offset_of!(RTL_USER_PROCESS_PARAMETERS, Reserved2);

/// Where a PEB and its process parameters hold the facts of a process's start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// The PEB of a process of the host's own word size: a native one (measured on x64 builds 20348 and 26100 and
    /// ARM64 build 26200), and an x64 or ARM64EC one on an ARM64 host (build 26200; no test reads an ARM64EC child).
    Native,
    /// The 32-bit PEB of an x86 process on a 64-bit host (WOW64). The offsets were measured against such
    /// processes' own reports, on x64 (build 26100) and ARM64 (build 26200); the tests also pass on x64 build 20348.
    X86,
}

impl Layout {
    fn offset(self, field: PebField) -> usize {
        match (self, field) {
            (Self::Native, PebField::Ldr) => offset_of!(PEB, Ldr),
            (Self::Native, PebField::CrossProcessFlags) => CROSS_PROCESS_FLAGS,
            (Self::Native, PebField::ProcessParameters) => offset_of!(PEB, ProcessParameters),
            (Self::X86, PebField::Ldr) => 0x0c,
            (Self::X86, PebField::CrossProcessFlags) => 0x28,
            (Self::X86, PebField::ProcessParameters) => 0x10,
        }
    }

    /// The offset of `ConsoleHandle` in the parameters block.
    fn console_handle(self) -> usize {
        match self {
            Self::Native => CONSOLE_HANDLE,
            Self::X86 => 0x10,
        }
    }

    /// The size of a pointer or a handle.
    fn word(self) -> usize {
        match self {
            Self::Native => size_of::<usize>(),
            Self::X86 => size_of::<u32>(),
        }
    }
}

/// A word of the PEB that [`Peb::read`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PebField {
    /// `Ldr`: set once ntdll's loader has begun initialising the process, before any program code runs.
    Ldr,
    /// `CrossProcessFlags`, a `ULONG` (read as 4 bytes).
    CrossProcessFlags,
    /// `ProcessParameters`, the pointer to the parameters block. The loader moves the block while the
    /// process starts (a read through the old pointer fails with `ERROR_PARTIAL_COPY`, with the initialising
    /// bit set), so the pointer counts only when it is read after the bit was seen clear.
    ProcessParameters,
}

impl PebField {
    fn what(self) -> &'static str {
        match self {
            Self::Ldr => "the PEB's loader pointer",
            Self::CrossProcessFlags => "the PEB's cross-process flags",
            Self::ProcessParameters => "the process parameters pointer",
        }
    }
}

/// How far a process had got in starting when its memory was read. The parameters block's console handle
/// is read only for [`Finished`](Self::Finished).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupRead {
    /// `Ldr` is null: the loader has not begun (a process created suspended and never run).
    NotBegun,
    /// `Ldr` is set and `ProcessInitializing` is set: the loader is running the process's start-up.
    Initializing,
    /// `Ldr` is set and `ProcessInitializing` is clear. `console_handle` is
    /// `RTL_USER_PROCESS_PARAMETERS.ConsoleHandle`: a value `0`, `-1`, `-3`, `4` or a console's handle. A 32-bit
    /// child's is its 32 bits, zero-extended.
    Finished { console_handle: isize },
}

impl StartupRead {
    /// The child finished starting with no console: [`Finished`](Self::Finished) with console handle `0`,
    /// the only state of such a child (handle `4` is positive and attaches nothing).
    pub(crate) fn finished_without_console(self) -> bool {
        matches!(self, StartupRead::Finished { console_handle: 0 })
    }
}

/// One of the PEBs of the process a handle names. The handle needs `PROCESS_QUERY_LIMITED_INFORMATION`, and
/// `PROCESS_VM_READ` for a read.
struct Peb {
    process: HANDLE,
    address: usize,
    layout: Layout,
}

impl Peb {
    /// The PEB of `process` that `layout` describes.
    fn of(process: HANDLE, layout: Layout) -> io::Result<Self> {
        let address = match layout {
            Layout::Native => {
                let mut info = PROCESS_BASIC_INFORMATION::default();
                // SAFETY: class 0 writes a `PROCESS_BASIC_INFORMATION`.
                unsafe { super::query(process, ProcessBasicInformation, &mut info) }.map_err(|status| {
                    io_context(
                        "NtQueryInformationProcess(ProcessBasicInformation) failed",
                        nt_io_error(status),
                    )
                })?;
                info.PebBaseAddress as usize
            }
            Layout::X86 => {
                let mut address = 0usize;
                // SAFETY: class 26 writes a `ULONG_PTR`, the address of the 32-bit PEB.
                unsafe { super::query(process, ProcessWow64Information, &mut address) }.map_err(|status| {
                    io_context(
                        "NtQueryInformationProcess(ProcessWow64Information) failed",
                        nt_io_error(status),
                    )
                })?;
                address
            }
        };
        if address == 0 {
            return Err(io::Error::other("the process has no PEB"));
        }
        Ok(Self {
            process,
            address,
            layout,
        })
    }

    /// Reads `field`, in one `ReadProcessMemory`. A `CrossProcessFlags` is widened to a `usize`.
    fn read(&self, field: PebField) -> io::Result<usize> {
        let size = match field {
            PebField::CrossProcessFlags => size_of::<u32>(),
            PebField::Ldr | PebField::ProcessParameters => self.layout.word(),
        };
        read_word(
            self.process,
            self.address + self.layout.offset(field),
            size,
            field.what(),
        )
    }
}

/// Reads `field` of the native PEB of the process `process` names, which a 32-bit process on a 64-bit host
/// has too: the 64-bit loader sets it first. The handle needs `PROCESS_QUERY_LIMITED_INFORMATION` and
/// `PROCESS_VM_READ`.
pub(crate) fn read_peb(process: HANDLE, field: PebField) -> io::Result<usize> {
    Peb::of(process, Layout::Native)?.read(field)
}

/// Reads how far the process `process` names has got in starting ([`StartupRead`]). A child of a kind whose
/// layout was not measured (see [`start_layout`]) is an `ErrorKind::Unsupported` error and nothing is read. A
/// read that fails is the error, of the OS error's kind. The handle needs the rights [`read_peb`] does.
pub(crate) fn start_state(process: HANDLE) -> io::Result<StartupRead> {
    let layout = start_layout(process)?;
    let peb = Peb::of(process, layout)?;
    if peb.read(PebField::Ldr)? == 0 {
        return Ok(StartupRead::NotBegun);
    }
    if peb.read(PebField::CrossProcessFlags)? as u32 & PROCESS_INITIALIZING != 0 {
        return Ok(StartupRead::Initializing);
    }
    let parameters = peb.read(PebField::ProcessParameters)?;
    if parameters == 0 {
        return Err(io::Error::other("the process has no parameters block"));
    }
    let console_handle = read_word(
        process,
        parameters + layout.console_handle(),
        layout.word(),
        "the console handle",
    )?;
    Ok(StartupRead::Finished {
        console_handle: console_handle as isize,
    })
}

/// The machine this build of cosca is for, as the OS names it: `UNKNOWN` for an architecture whose layout
/// of a process's start-up state was not measured.
const BUILD_MACHINE: IMAGE_FILE_MACHINE = if cfg!(target_arch = "x86_64") {
    IMAGE_FILE_MACHINE_AMD64
} else if cfg!(target_arch = "aarch64") {
    IMAGE_FILE_MACHINE_ARM64
} else {
    IMAGE_FILE_MACHINE_UNKNOWN
};

/// The layout that holds the start-up state of `process`, or an `ErrorKind::Unsupported` error for a child whose
/// layout was not measured (see [`layout_for`]).
fn start_layout(process: HANDLE) -> io::Result<Layout> {
    let mut wow64 = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut host = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: both buffers are the ones the call writes.
    unsafe { IsWow64Process2(process, &mut wow64, Some(&mut host)) }
        .map_err(|e| io_context("IsWow64Process2 failed", win32_io_error(e)))?;
    layout_for(BUILD_MACHINE, host, wow64)
}

/// The refusal of a child whose layout was not measured; `why` goes in its text.
fn not_measured(why: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("the layout of the process's start-up state was not measured: {why}"),
    )
}

/// The layout of a child's start-up state, over the facts `IsWow64Process2` gives: the machine `build` of
/// this build of cosca, the `host`'s native machine and the child's machine under WOW64 (`UNKNOWN` when it
/// is not under WOW64). A child of an ARM64 host that is not under WOW64 is an ARM64, an x64 or an ARM64EC one, and
/// all three have the native layout.
fn layout_for(build: IMAGE_FILE_MACHINE, host: IMAGE_FILE_MACHINE, wow64: IMAGE_FILE_MACHINE) -> io::Result<Layout> {
    if build != IMAGE_FILE_MACHINE_AMD64 && build != IMAGE_FILE_MACHINE_ARM64 {
        return Err(not_measured("this build of cosca is for neither x64 nor ARM64".into()));
    }
    if host != build {
        return Err(not_measured(format!(
            "the host's native machine ({:#x}) is not this build's ({:#x})",
            host.0, build.0
        )));
    }
    match wow64 {
        IMAGE_FILE_MACHINE_UNKNOWN => Ok(Layout::Native),
        IMAGE_FILE_MACHINE_I386 => Ok(Layout::X86),
        other => Err(not_measured(format!("it runs under WOW64 as machine {:#x}", other.0))),
    }
}

/// The little-endian word of `size` bytes at `address`, zero-extended.
fn read_word(process: HANDLE, address: usize, size: usize, what: &str) -> io::Result<usize> {
    let mut word = [0u8; size_of::<usize>()];
    read_exact(process, address, &mut word[..size], what)?;
    Ok(usize::from_le_bytes(word))
}

/// A short read is an error.
fn read_exact(process: HANDLE, address: usize, buf: &mut [u8], what: &str) -> io::Result<()> {
    let mut read = 0usize;
    // SAFETY: `buf` is a writable buffer of the length passed; the address is read in the other process
    // and never dereferenced here.
    unsafe {
        ReadProcessMemory(
            process,
            address as *const c_void,
            buf.as_mut_ptr().cast(),
            buf.len(),
            Some(&mut read),
        )
    }
    .map_err(|e| io_context(format!("ReadProcessMemory({what}) failed"), win32_io_error(e)))?;
    if read != buf.len() {
        return Err(io::Error::other(format!(
            "ReadProcessMemory({what}) read {read} of {} bytes",
            buf.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "peb_tests.rs"]
mod peb_tests;
