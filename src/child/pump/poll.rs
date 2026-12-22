//! Unix: stdin, stdout and stderr go through one `poll` loop on the calling thread.

use std::io::{self, ErrorKind, Read, Write};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};

use super::{Drain, Pump, Slot, Turn, CHUNK};
use crate::pipe::{set_blocking, set_nonblocking, PipeReader, PipeWriter};

pub(super) type Writer = PipeWriter;
pub(super) type Reader = PipeReader;

/// `pipe` as it was before [`Pump::new`] made it ready.
pub(super) fn writer_end(pipe: Writer) -> io::Result<PipeWriter> {
    set_blocking(&pipe)?;
    set_sigpipe(&pipe, true)?;
    Ok(pipe)
}

/// See [`writer_end`].
pub(super) fn reader_end(pipe: Reader) -> io::Result<PipeReader> {
    set_blocking(&pipe)?;
    Ok(pipe)
}

impl<'a> Pump<'a, PipeWriter, PipeReader> {
    pub(super) fn new(
        stdin: Option<PipeWriter>,
        input: &'a [u8],
        stdout: Option<PipeReader>,
        stderr: Option<PipeReader>,
    ) -> Self {
        Pump::assemble(
            stdin,
            input,
            stdout,
            stderr,
            |pipe| {
                set_nonblocking(&pipe)?;
                set_sigpipe(&pipe, false)?;
                Ok(pipe)
            },
            |pipe| {
                set_nonblocking(&pipe)?;
                Ok(pipe)
            },
        )
    }

    /// One turn: waits up to `remaining` (`None`: for ever) for a stream to be ready, and serves those that
    /// are. Fails only when `poll` does.
    pub(super) fn turn(&mut self, remaining: Option<Duration>) -> io::Result<Turn> {
        let mut slots = Vec::with_capacity(3);
        let mut fds = Vec::with_capacity(3);
        if let Some(feed) = &self.feed {
            slots.push(Slot::Stdin);
            fds.push(PollFd::new(&feed.pipe, PollFlags::OUT));
        }
        if let Some(pipe) = &self.stdout.pipe {
            slots.push(Slot::Stdout);
            fds.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(pipe) = &self.stderr.pipe {
            slots.push(Slot::Stderr);
            fds.push(PollFd::new(pipe, PollFlags::IN));
        }
        if fds.is_empty() {
            return Ok(Turn::Closed);
        }
        if !crate::wait::poll_within(&mut fds, remaining)? {
            return Ok(Turn::Idle);
        }
        // Any event (readable, writable, hung up, error) is served by trying the operation:
        // it reports EOF or a broken pipe itself.
        let ready: Vec<Slot> = slots
            .iter()
            .zip(&fds)
            .filter(|(_, fd)| !fd.revents().is_empty())
            .map(|(slot, _)| *slot)
            .collect();
        drop(fds);
        let mut chunk = vec![0u8; CHUNK];
        for slot in ready {
            match slot {
                Slot::Stdin => self.write_some(),
                Slot::Stdout => self.stdout.read_some(&mut chunk),
                Slot::Stderr => self.stderr.read_some(&mut chunk),
            }
        }
        Ok(if self.is_closed() { Turn::Closed } else { Turn::Served })
    }

    /// Resolves when an open stream may be ready, or `deadline` passes. tokio's own pipe ends are not used: one
    /// shows nothing until the reactor has run, and the ends go back to the child. So each wait registers the
    /// ends it borrows, and the registration, which reports what is ready already, ends with it.
    #[cfg(feature = "tokio")]
    pub(super) async fn ready(&self, deadline: Option<std::time::Instant>) -> io::Result<()> {
        use std::os::fd::{AsFd, BorrowedFd};
        use std::task::Poll;

        use ::tokio::io::unix::AsyncFd;
        use ::tokio::io::Interest;

        fn register(pipe: &impl AsFd, interest: Interest) -> io::Result<AsyncFd<BorrowedFd<'_>>> {
            AsyncFd::with_interest(pipe.as_fd(), interest)
        }
        let stdin = self.feed.as_ref().map(|feed| register(&feed.pipe, Interest::WRITABLE));
        let stdin = stdin.transpose()?;
        let outputs = [&self.stdout, &self.stderr]
            .into_iter()
            .filter_map(|drain| drain.pipe.as_ref())
            .map(|pipe| register(pipe, Interest::READABLE))
            .collect::<io::Result<Vec<_>>>()?;
        let ready = std::future::poll_fn(|cx| {
            if let Some(Poll::Ready(ready)) = stdin.as_ref().map(|stdin| stdin.poll_write_ready(cx)) {
                return Poll::Ready(ready.map(drop));
            }
            for output in &outputs {
                if let Poll::Ready(ready) = output.poll_read_ready(cx) {
                    return Poll::Ready(ready.map(drop));
                }
            }
            Poll::Pending
        });
        match deadline {
            Some(at) => crate::tokio::wait::arm_at(at, ready).await.unwrap_or(Ok(())),
            None => ready.await,
        }
    }

    /// Nothing is under way between turns: each read and write ends in its turn.
    pub(super) fn settle(&mut self) {}

    fn write_some(&mut self) {
        let Some(feed) = &mut self.feed else { return };
        match write_without_sigpipe(&mut feed.pipe, feed.rest) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            written => self.wrote(written),
        }
    }
}

impl Drain<PipeReader> {
    fn read_some(&mut self, chunk: &mut [u8]) {
        let Some(pipe) = &mut self.pipe else { return };
        match pipe.read(chunk) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            read => {
                if !self.collected.took(read, chunk) {
                    self.pipe = None;
                }
            }
        }
    }
}

// SIGPIPE =====
//
// Writing to a pipe nobody reads raises `SIGPIPE`, and a host that left its disposition at the
// default dies of it (a C host, a cdylib, `-Zon-broken-pipe=kill`); Rust's runtime ignores it, but a
// library cannot rely on that. Either way the write reports `EPIPE`.

/// macOS: whether a write to the broken `pipe` raises `SIGPIPE` (`F_SETNOSIGPIPE`). Forbidden before the
/// first write, so that write fails with `EPIPE` and raises nothing. macOS delivers that signal to the
/// process, not the writing thread, so the guard of the other systems cannot catch it.
#[cfg(target_os = "macos")]
fn set_sigpipe(pipe: &PipeWriter, raised: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `fcntl(F_SETNOSIGPIPE, int)` on a descriptor `pipe` keeps open. rustix has no wrapper.
    let status = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETNOSIGPIPE, libc::c_int::from(!raised)) };
    if status == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One `write`. `set_sigpipe` already stopped the pipe from raising `SIGPIPE`.
#[cfg(target_os = "macos")]
fn write_without_sigpipe(pipe: &mut PipeWriter, bytes: &[u8]) -> io::Result<usize> {
    pipe.write(bytes)
}

/// Other Unixes: nothing to set up; `write_without_sigpipe` blocks the signal around each write.
#[cfg(not(target_os = "macos"))]
fn set_sigpipe(_: &PipeWriter, _raised: bool) -> io::Result<()> {
    Ok(())
}

/// One `write` that cannot kill the host. `SIGPIPE` is blocked on this thread around the write
/// (the signal is thread-directed here); the one the write raised is consumed, and one already
/// pending (the host's own) is left for the host.
#[cfg(not(target_os = "macos"))]
fn write_without_sigpipe(pipe: &mut PipeWriter, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: plain signal-mask calls on a set initialised by `sigemptyset`, restoring the mask
    // before returning. `sigwait` runs only when `SIGPIPE` is pending and blocked here, so it
    // returns at once.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        let mut old: libc::sigset_t = std::mem::zeroed();
        let blocked = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
        debug_assert_eq!(blocked, 0, "block SIGPIPE");
        let was_pending = sigpipe_pending();
        let written = pipe.write(bytes);
        if matches!(&written, Err(e) if e.kind() == ErrorKind::BrokenPipe) && !was_pending && sigpipe_pending() {
            let mut signo = 0;
            let waited = libc::sigwait(&set, &mut signo);
            debug_assert_eq!(waited, 0, "consume SIGPIPE");
        }
        let restored = libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        debug_assert_eq!(restored, 0, "restore the signal mask");
        written
    }
}

/// Whether `SIGPIPE` is pending for the calling thread or the process.
#[cfg(not(target_os = "macos"))]
fn sigpipe_pending() -> bool {
    // SAFETY: `sigpending` fills a zeroed set the call owns; `sigismember` only reads it.
    unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        let status = libc::sigpending(&mut pending);
        debug_assert_eq!(status, 0, "read the pending signals");
        libc::sigismember(&pending, libc::SIGPIPE) == 1
    }
}
