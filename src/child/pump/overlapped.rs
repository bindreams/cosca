//! Windows: stdin, stdout and stderr go through overlapped operations on the calling thread, which
//! waits for whichever completes first.
//!
//! Each open stream has one operation in flight, an [`Op`] with an `OVERLAPPED` and an event of its
//! own and the buffer the kernel reads or writes. The ends are the spawn's (overlapped, made by
//! `child_pipe`).

use std::io;
#[cfg(feature = "tokio")]
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};

use super::{Drain, Pump, Slot, Turn, CHUNK};
use crate::pipe::windows::{eof_as_zero, write_room, Operation, StartOutcome};
use crate::pipe::{PipeReader, PipeWriter};

pub(super) type Writer = Op<PipeWriter>;
pub(super) type Reader = Op<PipeReader>;

/// The end of `op`, which has no operation in flight.
pub(super) fn writer_end(op: Writer) -> io::Result<PipeWriter> {
    Ok(op.end)
}

/// See [`writer_end`].
pub(super) fn reader_end(op: Reader) -> io::Result<PipeReader> {
    Ok(op.end)
}

/// A pipe end and the one operation in flight on it. The operation owns the end, so the handle
/// outlives the operation, and the buffer, so the kernel's view of it is valid until the operation
/// is over.
pub(super) struct Op<E: AsHandle> {
    // Drop order matters: a pending `operation` cancels itself and waits for the kernel to let go
    // when it drops, which must come before the buffer and the end are freed.
    operation: Operation,
    buffer: Vec<u8>,
    end: E,
}

impl<E: AsHandle> Op<E> {
    pub(super) fn new(end: E) -> io::Result<Self> {
        // `is_overlapped` exists only where something asserts with it.
        #[cfg(debug_assertions)]
        assert!(
            crate::pipe::windows::is_overlapped(end.as_handle()).expect("query the end's mode"),
            "communicate drains the spawn's ends, which are overlapped"
        );
        Ok(Op {
            operation: Operation::new()?,
            buffer: Vec::new(),
            end,
        })
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.end.as_handle().as_raw_handle())
    }

    /// The event that fires when the operation in flight completes.
    pub(super) fn event(&self) -> HANDLE {
        self.operation.event()
    }

    /// Whether the operation has completed; does not wait.
    pub(super) fn is_done(&self) -> io::Result<bool> {
        // SAFETY: the event is the operation's own, live for the call.
        match unsafe { WaitForSingleObject(self.event(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Ends the operation after it completed: the bytes moved. A read's are in [`buffer`](Self::buffer). `None`:
    /// it was cancelled, having moved nothing, as Windows does when the thread that started it ends.
    pub(super) fn complete(&mut self) -> Option<io::Result<usize>> {
        self.operation.finish_unless_cancelled()
    }

    /// Ends the operation in flight, if there is one, now: the result it completed with, or `None` if it was
    /// cancelled, having moved nothing.
    pub(super) fn stop(&mut self) -> Option<io::Result<usize>> {
        self.operation.stop()
    }

    fn is_idle(&self) -> bool {
        self.operation.is_idle()
    }

    pub(super) fn buffer(&self) -> &[u8] {
        &self.buffer
    }
}

impl Op<PipeReader> {
    /// Starts a read of up to [`CHUNK`] bytes into the buffer.
    pub(super) fn start_read(&mut self) -> io::Result<()> {
        self.buffer.resize(CHUNK, 0);
        let handle = self.handle();
        // SAFETY: the buffer is this `Op`'s own and is not touched until the operation ends, in
        // `complete` or the drop; the end is open until then, since `Op` owns it. The `OVERLAPPED`
        // is boxed, so moving the `Op` while pending is fine.
        unsafe { self.operation.read(handle, &mut self.buffer) }.map(|_| ())
    }
}

impl Op<PipeWriter> {
    /// Starts a write of `bytes`.
    ///
    /// # Safety
    ///
    /// `bytes` must stay live and unmoved until the operation ends, in `complete` or the drop.
    pub(super) unsafe fn start_write(&mut self, bytes: &[u8]) -> io::Result<StartOutcome> {
        let handle = self.handle();
        // SAFETY: `bytes` is the caller's contract; the end is open until the operation ends, since
        // `Op` owns it.
        unsafe { self.operation.write(handle, bytes) }
    }

    /// How many bytes a write can put in the pipe now ([`write_room`]).
    fn room(&self) -> io::Result<usize> {
        write_room(self.end.as_handle())
    }
}

impl<'a> Pump<'a, Op<PipeWriter>, Op<PipeReader>> {
    pub(super) fn new(
        stdin: Option<PipeWriter>,
        input: &'a [u8],
        stdout: Option<PipeReader>,
        stderr: Option<PipeReader>,
    ) -> Self {
        Pump::assemble(stdin, input, stdout, stderr, Op::new, Op::new)
    }

    /// One turn: starts an operation on every open stream that has none, waits up to `remaining` (`None`: for
    /// ever) for one to complete, and serves those that have. Fails only when a wait does; the operations
    /// still in flight are then ended by the drop of the pump.
    pub(super) fn turn(&mut self, remaining: Option<Duration>) -> io::Result<Turn> {
        for slot in [Slot::Stdin, Slot::Stdout, Slot::Stderr] {
            self.issue(slot);
        }
        // Every open stream has an operation in flight.
        let (slots, events): (Vec<Slot>, Vec<HANDLE>) = [
            (Slot::Stdin, self.feed.as_ref().map(|feed| feed.pipe.event())),
            (Slot::Stdout, self.stdout.pipe.as_ref().map(Op::event)),
            (Slot::Stderr, self.stderr.pipe.as_ref().map(Op::event)),
        ]
        .into_iter()
        .filter_map(|(slot, event)| Some((slot, event?)))
        .unzip();
        if events.is_empty() {
            return Ok(Turn::Closed);
        }
        if !wait_any(&events, remaining)? {
            return Ok(Turn::Idle);
        }
        // Every stream whose operation completed is served, as every ready fd is on Unix: what
        // one wait woke for is not the only one that may be done.
        for slot in slots {
            if self.is_done(slot)? {
                self.complete(slot);
            }
        }
        Ok(if self.is_closed() { Turn::Closed } else { Turn::Served })
    }

    /// Resolves when an operation in flight, which every open stream has after an idle turn, completes, or
    /// `deadline` passes. The wait is the OS's on the operations' events. tokio's own pipe ends are not used: a
    /// handle never leaves the completion port it was registered with, and the ends go back to the child.
    #[cfg(feature = "tokio")]
    pub(super) fn ready(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        let events: Vec<BorrowedHandle<'_>> = [
            self.feed.as_ref().map(|feed| feed.pipe.operation.event_handle()),
            self.stdout.pipe.as_ref().map(|op| op.operation.event_handle()),
            self.stderr.pipe.as_ref().map(|op| op.operation.event_handle()),
        ]
        .into_iter()
        .flatten()
        .collect();
        async move {
            crate::os_process::windows::registered_wait::wait_any(events.iter().copied(), deadline)
                .await
                .map(drop)
        }
    }

    /// Ends every operation in flight. One that completed before it could be cancelled is served: its bytes
    /// have left the pipe, or are in it.
    pub(super) fn settle(&mut self) {
        if let Some(written) = self.feed.as_mut().and_then(|feed| feed.pipe.stop()) {
            self.wrote(written);
        }
        for drain in [&mut self.stdout, &mut self.stderr] {
            if let Some(read) = drain.pipe.as_mut().and_then(Op::stop) {
                drain.read(read);
            }
        }
    }

    fn is_done(&self, slot: Slot) -> io::Result<bool> {
        match slot {
            Slot::Stdin => self.feed.as_ref().map_or(Ok(false), |feed| feed.pipe.is_done()),
            Slot::Stdout => self.stdout.pipe.as_ref().map_or(Ok(false), Op::is_done),
            Slot::Stderr => self.stderr.pipe.as_ref().map_or(Ok(false), Op::is_done),
        }
    }

    /// Starts the next operation of a stream that is still open and has none. One that cannot even start
    /// has ended the way a completed one would.
    fn issue(&mut self, slot: Slot) {
        match slot {
            Slot::Stdin => {
                let Some(feed) = self.feed.as_mut().filter(|feed| feed.pipe.is_idle()) else {
                    return;
                };
                // A write that is cancelled reports no bytes, also when the child has read some of it. So no
                // write of more than one byte may wait: each is sized to the room in the pipe, a lower bound on
                // what it takes whole at once. With no room, one byte waits for some, and one byte is read
                // whole or not at all.
                let room = match feed.pipe.room() {
                    Ok(room) => room,
                    Err(e) => return self.wrote(Err(e)),
                };
                let n = feed.rest.len().min(CHUNK).min(room.max(1));
                // SAFETY: the bytes are the pump's input, `'a`, which outlives the pump and is never
                // moved; the pump's drop ends the operation first.
                match unsafe { feed.pipe.start_write(&feed.rest[..n]) } {
                    // While the pump is the only writer, the room can only grow until the write, or go to a
                    // read the child posts, which the write then fills.
                    Ok(started) => debug_assert!(
                        room == 0 || started == StartOutcome::Completed,
                        "a write of {n} bytes into {room} bytes of room waits"
                    ),
                    Err(e) => self.wrote(Err(e)),
                }
            }
            Slot::Stdout => self.stdout.issue(),
            Slot::Stderr => self.stderr.issue(),
        }
    }

    /// Takes the result of the operation of `slot` that completed.
    fn complete(&mut self, slot: Slot) {
        match slot {
            Slot::Stdin => {
                let Some(feed) = &mut self.feed else { return };
                if let Some(written) = feed.pipe.complete() {
                    self.wrote(written);
                }
            }
            Slot::Stdout => self.stdout.complete(),
            Slot::Stderr => self.stderr.complete(),
        }
    }
}

impl Drain<Op<PipeReader>> {
    fn issue(&mut self) {
        let Some(op) = self.pipe.as_mut().filter(|op| op.is_idle()) else {
            return;
        };
        if let Err(e) = op.start_read() {
            if !self.collected.took(eof_as_zero(Err(e)), &[]) {
                self.pipe = None;
            }
        }
    }

    fn complete(&mut self) {
        let Some(op) = &mut self.pipe else { return };
        if let Some(read) = op.complete() {
            self.read(read);
        }
    }

    /// Takes the result of a read that has ended.
    fn read(&mut self, read: io::Result<usize>) {
        let Some(op) = &self.pipe else { return };
        // A read that succeeds with no bytes is not EOF here (it is on Unix, as `read(2)` has it):
        // the end closing is `ERROR_BROKEN_PIPE`, which `eof_as_zero` turns into the EOF read.
        let read = match read {
            Ok(0) => return,
            read => eof_as_zero(read),
        };
        if !self.collected.took(read, op.buffer()) {
            self.pipe = None;
        }
    }
}

/// Waits up to `remaining` (`None`: for ever) for one of `events` to fire, and says whether one did. `false`
/// is no proof that the time has passed: the caller's loop checks its deadline and arms again
/// ([`win32_timeout_ms`](crate::wait::win32_timeout_ms)).
fn wait_any(events: &[HANDLE], remaining: Option<Duration>) -> io::Result<bool> {
    #[cfg(test)]
    crate::wait::block_probe::blocking(remaining, crate::wait::block_probe::WaitObject::Handles);
    // SAFETY: the events are those of live operations, each owned by its `Op`.
    let waited = unsafe { WaitForMultipleObjects(events, false, crate::wait::win32_timeout_ms(remaining)) };
    if waited == WAIT_TIMEOUT {
        return Ok(false);
    }
    let index = waited.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
    if index < events.len() {
        Ok(true)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
#[path = "overlapped_tests.rs"]
mod overlapped_tests;
