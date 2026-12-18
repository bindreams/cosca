//! A FUSE file system that holds every write until it is told to answer: the lib's test binary re-run as
//! [`ROLE`] with a mount point. A process writing to it waits in the kernel for the answer, a wait the
//! cgroup freezer cannot interrupt, so a cgroup holding the writer does not reach `frozen 1` until the
//! server answers.
//!
//! The server gives itself a private mount namespace and mounts there, so the mount is gone with the
//! process; a writer enters that namespace (`nsenter --mount=/proc/<server>/ns/mnt`). The file system has
//! one regular file, `f`. Requests are answered as the kernel's FUSE protocol (`linux/fuse.h`, 7.31) asks:
//! `INIT`, `LOOKUP` of `f`, `GETATTR`, `OPEN`, `FLUSH` and `RELEASE`; `WRITE` is held; `INTERRUPT` and
//! the forgets get no answer; anything else is `ENOSYS`.
//!
//! On stdout the server reports `R` once `INIT` is answered and `W` at each write it takes in. A byte `r`
//! on stdin answers every held write and every later one; stdin's end ends the server, which aborts the
//! connection: every request still waiting fails.

use std::ffi::OsString;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};

use super::fixture_role::FixtureRole;

pub(crate) const ROLE: FixtureRole = FixtureRole::new("--cosca-fuse-server", run);

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const OPEN: u32 = 14;
const WRITE: u32 = 16;
const RELEASE: u32 = 18;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const INTERRUPT: u32 = 36;
const BATCH_FORGET: u32 = 42;

/// The root's node id, which the kernel fixes; `f` is node 2.
const ROOT: u64 = 1;
const FILE: u64 = 2;

/// `fuse_in_header`'s size; its fields are read by offset.
const IN_HEADER: usize = 40;
/// `fuse_attr`'s size.
const ATTR: usize = 88;

fn run(args: &[OsString]) -> ! {
    let [mount_point] = args else {
        panic!("fuse_server takes a mount point: {args:?}")
    };
    enter_a_private_mount_namespace();
    let fuse = open_fuse();
    mount(&fuse, mount_point);
    serve(&fuse)
}

fn enter_a_private_mount_namespace() {
    // SAFETY: plain syscalls on valid NUL-terminated strings.
    unsafe {
        assert_eq!(
            libc::unshare(libc::CLONE_NEWNS),
            0,
            "unshare: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null()
            ),
            0,
            "make / private: {}",
            std::io::Error::last_os_error()
        );
    }
}

fn open_fuse() -> OwnedFd {
    // SAFETY: a plain syscall on a valid NUL-terminated string.
    let fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(fd >= 0, "open /dev/fuse: {}", std::io::Error::last_os_error());
    // SAFETY: `fd` was just opened and is owned here alone.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn mount(fuse: &OwnedFd, at: &OsString) {
    let at = std::ffi::CString::new(at.as_encoded_bytes()).expect("no NUL");
    // SAFETY: plain syscalls.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let options = std::ffi::CString::new(format!(
        "fd={},rootmode=40000,user_id={uid},group_id={gid}",
        fuse.as_raw_fd()
    ))
    .expect("no NUL");
    // SAFETY: a plain syscall on valid NUL-terminated strings.
    let mounted = unsafe {
        libc::mount(
            c"cosca-fuse".as_ptr(),
            at.as_ptr(),
            c"fuse".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            options.as_ptr().cast(),
        )
    };
    assert_eq!(mounted, 0, "mount fuse: {}", std::io::Error::last_os_error());
}

fn serve(fuse: &OwnedFd) -> ! {
    use rustix::event::{PollFd, PollFlags};

    let stdin = std::io::stdin();
    // Each held write: its request, and the bytes it asked to write.
    let mut held: Vec<(u64, u32)> = Vec::new();
    let mut answer_writes = false;
    let mut buf = vec![0u8; (1 << 20) + 8192];
    loop {
        let mut fds = [
            PollFd::from_borrowed_fd(fuse.as_fd(), PollFlags::IN),
            PollFd::from_borrowed_fd(stdin.as_fd(), PollFlags::IN),
        ];
        crate::wait::poll_ready(&mut fds).expect("poll the server's descriptors");
        if !fds[1].revents().is_empty() {
            // Unbuffered: a byte a buffer took would not wake the next poll.
            let mut byte = [0u8];
            match rustix::io::read(stdin.as_fd(), &mut byte) {
                Ok(0) => std::process::exit(0),
                Ok(_) if byte[0] == b'r' => {
                    answer_writes = true;
                    for (unique, size) in held.drain(..) {
                        reply(fuse, unique, 0, &write_out(size));
                    }
                }
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => panic!("read the server's stdin: {e}"),
            }
        }
        if fds[0].revents().is_empty() {
            continue;
        }
        let n = match rustix::io::read(fuse, &mut buf) {
            Ok(n) => n,
            // The request was interrupted before it was read.
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::INTR) => continue,
            Err(e) => panic!("read /dev/fuse: {e}"),
        };
        let request = &buf[..n];
        let opcode = u32_at(request, 4);
        let unique = u64_at(request, 8);
        let node = u64_at(request, 16);
        let arg = &request[IN_HEADER..];
        match opcode {
            INIT => {
                reply(fuse, unique, 0, &init_out(arg));
                note(b'R');
            }
            LOOKUP if arg.split(|&b| b == 0).next() == Some(b"f") => reply(fuse, unique, 0, &entry_out()),
            LOOKUP => reply(fuse, unique, -libc::ENOENT, &[]),
            GETATTR => reply(fuse, unique, 0, &attr_out(node)),
            // `fuse_open_out`: the file handle 1, no flags.
            OPEN => reply(fuse, unique, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            WRITE => {
                note(b'W');
                // `fuse_write_in`'s `size`.
                let size = u32_at(arg, 16);
                if answer_writes {
                    reply(fuse, unique, 0, &write_out(size));
                } else {
                    held.push((unique, size));
                }
            }
            FLUSH | RELEASE => reply(fuse, unique, 0, &[]),
            INTERRUPT | FORGET | BATCH_FORGET => {}
            _ => reply(fuse, unique, -libc::ENOSYS, &[]),
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// `fuse_out_header` (`len`, `error`, `unique`) then `arg`. A request whose caller is gone answers
/// `ENOENT`, which is no failure of the server.
fn reply(fuse: &OwnedFd, unique: u64, error: i32, arg: &[u8]) {
    let mut out = Vec::with_capacity(16 + arg.len());
    out.extend_from_slice(&u32::try_from(16 + arg.len()).expect("small").to_ne_bytes());
    out.extend_from_slice(&error.to_ne_bytes());
    out.extend_from_slice(&unique.to_ne_bytes());
    out.extend_from_slice(arg);
    match rustix::io::write(fuse, &out) {
        Ok(_) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => panic!("answer FUSE request {unique}: {e}"),
    }
}

fn note(byte: u8) {
    let mut out = std::io::stdout().lock();
    out.write_all(&[byte]).expect("note to the test");
    out.flush().expect("note to the test");
}

/// `fuse_init_out`, 64 bytes: the protocol version, the kernel's readahead, no flags, 16 background
/// requests, a congestion threshold of 12 and writes of up to 64 KiB.
fn init_out(init_in: &[u8]) -> Vec<u8> {
    let minor = u32_at(init_in, 4).min(FUSE_KERNEL_MINOR_VERSION);
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&FUSE_KERNEL_VERSION.to_ne_bytes());
    out.extend_from_slice(&minor.to_ne_bytes());
    out.extend_from_slice(&u32_at(init_in, 8).to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&16u16.to_ne_bytes());
    out.extend_from_slice(&12u16.to_ne_bytes());
    out.extend_from_slice(&65536u32.to_ne_bytes());
    out.resize(64, 0);
    out
}

/// `fuse_attr` of `node`: the root a directory, `f` an empty regular file anyone may write.
fn attr(node: u64) -> Vec<u8> {
    let (mode, nlink) = if node == ROOT {
        (libc::S_IFDIR | 0o755, 2u32)
    } else {
        (libc::S_IFREG | 0o666, 1u32)
    };
    let mut out = Vec::with_capacity(ATTR);
    out.extend_from_slice(&node.to_ne_bytes());
    // size, blocks, atime, mtime, ctime, and the three nanosecond fields.
    out.resize(8 + 5 * 8 + 3 * 4, 0);
    out.extend_from_slice(&mode.to_ne_bytes());
    out.extend_from_slice(&nlink.to_ne_bytes());
    // uid, gid, rdev.
    out.resize(out.len() + 3 * 4, 0);
    out.extend_from_slice(&4096u32.to_ne_bytes());
    out.resize(ATTR, 0);
    out
}

/// `fuse_attr_out`: no caching, then the attributes.
fn attr_out(node: u64) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out.extend_from_slice(&attr(node));
    out
}

/// `fuse_entry_out` for `f`: its node id, no caching, its attributes.
fn entry_out() -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + ATTR);
    out.extend_from_slice(&FILE.to_ne_bytes());
    out.resize(40, 0);
    out.extend_from_slice(&attr(FILE));
    out
}

/// `fuse_write_out`: all `size` bytes written.
fn write_out(size: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&size.to_ne_bytes());
    out
}
