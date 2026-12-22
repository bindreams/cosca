//! Deadlock-free `communicate`: stdin is fed while stdout and stderr are drained, all on the calling
//! thread, so no full pipe buffer wedges the child and nothing after the spawn needs a thread.
//!
//! The loop, its deadline, the state of the three streams and the merging of results are written once,
//! here. Each platform supplies how its pipe ends are made ready to be served (`Pump::new`) and given
//! back (`writer_end`, `reader_end`), and one turn of the loop (`Pump::turn`): `poll` on Unix, overlapped
//! operations on Windows.

use std::collections::BTreeMap;
use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Instant;

use crate::child::lifecycle::{status_of_outcome, Orphaned};
use crate::child::Child;
use crate::error::Error;
use crate::os_process::drive::RunOutcome;
use crate::pipe::{ParentEnd, PipeReader, PipeWriter};
use crate::stdio::Fd;
use crate::{CommunicateOutcome, Output, PartialOutput};

#[cfg(windows)]
#[path = "pump/overlapped.rs"]
mod overlapped;
#[cfg(windows)]
use overlapped as platform;
#[cfg(unix)]
#[path = "pump/poll.rs"]
mod poll;
#[cfg(unix)]
use poll as platform;

/// How many bytes one read or write moves.
const CHUNK: usize = 64 * 1024;

/// The error of `communicate` given input with no stdin to take it to. Nothing has been taken yet.
pub(crate) fn input_without_stdin() -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "communicate was given input, but the child's stdin is not piped or was already taken",
    ))
}

/// Serves the child's pipes until they have all ended, then waits for its exit, both until `deadline`
/// (`None`: for ever). A failed pump is the answer at once: the exit is not waited for.
pub(crate) fn communicate(
    child: &mut Child,
    input: Option<&[u8]>,
    deadline: Option<Instant>,
) -> Result<CommunicateOutcome, Error> {
    let mut pump = Pump::take(child, input)?;
    let ran = pump.run(deadline);
    let ended = pump.end(ran, &mut child.pipes);
    let status = if ended.served {
        child
            .reap_outcome(deadline)
            .and_then(|outcome| status_of_outcome(child.proc.pid(), outcome, Orphaned::Warn))
    } else {
        Ok(None)
    };
    merge(status, ended.pump_error, ended.finished)
}

/// [`communicate`], awaited: `deadline` is on the clock of the async waits
/// ([`tokio::drive`](crate::tokio::drive)'s). Dropping it closes the pipes it took; the child stays with its
/// handle. A pipe the runtime refuses is a failed pump.
#[cfg(feature = "tokio")]
pub(crate) async fn communicate_async(
    child: &mut Child,
    input: Option<Vec<u8>>,
    deadline: Option<Instant>,
) -> Result<CommunicateOutcome, Error> {
    let mut pump = Pump::take(child, input.as_deref())?;
    let ran = pump.run_async(deadline).await;
    let ended = pump.end(ran, &mut child.pipes);
    let status = if ended.served {
        let outcome = child.reap_outcome_async(deadline).await;
        outcome.and_then(|outcome| status_of_outcome(child.proc.pid(), outcome, Orphaned::Warn))
    } else {
        Ok(None)
    };
    merge(status, ended.pump_error, ended.finished)
}

impl CommunicateOutcome {
    /// The output of a call with no deadline, which ends only once the child and its pipes have: the drive
    /// with no deadline returns only `Finished`.
    pub(crate) fn without_deadline(self) -> Output {
        match self {
            CommunicateOutcome::Finished(output) => output,
            CommunicateOutcome::TimedOut(_) => unreachable!("a call with no deadline runs until the child ends"),
        }
    }
}

/// `status` is `None` when there is no exit status: the deadline came before the exit or before the pipes
/// ended, or the pump failed and the exit was not waited for.
///
/// The first failure is the answer, as it is: the wait's, else the pump's, else stdout's, stderr's or
/// stdin's, in that order. The later ones are its peers, each naming its stream (`stdout: ...`): below
/// it when it has a slot, else, since no variant's meaning covers a failed pipe, logged at warn
/// ([`Error::with_peers_or_warn`]).
///
/// When a stream failed and the deadline passed, the answer is [`Error::Communicate`] with what the call
/// moved, the failed stream's bytes included, and every failure, the first included, names its stream. A failed pump closed every pipe, so
/// its error is the answer as above.
pub(crate) fn merge(
    status: Result<Option<std::process::ExitStatus>, Error>,
    pump_error: Option<io::Error>,
    Finished {
        input,
        stdin,
        stdout,
        stderr,
    }: Finished,
) -> Result<CommunicateOutcome, Error> {
    let resumable = pump_error.is_none() && matches!(status, Ok(None));
    let mut streams: Vec<(&str, io::Error)> = Vec::new();
    streams.extend(pump_error.map(|e| ("pump", e)));
    streams.extend(stdout.error.map(|e| ("stdout", e)));
    streams.extend(stderr.error.map(|e| ("stderr", e)));
    streams.extend(stdin.err().map(|e| ("stdin", e)));
    let (stdout, stderr) = (stdout.bytes, stderr.bytes);
    let named = |streams: Vec<(&str, io::Error)>| {
        streams
            .into_iter()
            .map(|(stream, e)| Error::Io(crate::error::io_context(stream, e)))
            .collect::<Vec<_>>()
    };
    let partial = |stdout, stderr| PartialOutput {
        stdout,
        stderr,
        written: input.written,
        stdin_open: input.open,
    };
    match status {
        Err(wait) => Err(wait.with_peers_or_warn("communicate", named(streams))),
        Ok(_) if resumable && !streams.is_empty() => {
            let mut failures = named(streams).into_iter().map(Arc::new);
            let source = failures.next().expect("a failed stream");
            Err(Error::Communicate {
                partial: partial(stdout, stderr),
                source,
            }
            .with_peers(failures))
        }
        Ok(status) => {
            let mut streams = streams.into_iter();
            match streams.next() {
                None => Ok(match status {
                    Some(status) => CommunicateOutcome::Finished(Output { status, stdout, stderr }),
                    None => CommunicateOutcome::TimedOut(partial(stdout, stderr)),
                }),
                Some((_, first)) => Err(Error::Io(first).with_peers_or_warn("communicate", named(streams.collect()))),
            }
        }
    }
}

/// The three streams of one `communicate`, each present while it is still open. `W` and `R` are the
/// platform's write and read ends.
struct Pump<'a, W, R> {
    feed: Option<Feed<'a, W>>,
    input: InputProgress,
    stdin_error: Option<io::Error>,
    stdout: Drain<R>,
    stderr: Drain<R>,
}

/// Input not yet written, and the pipe it goes to.
struct Feed<'a, W> {
    pipe: W,
    rest: &'a [u8],
    _borrow: InputBorrow<'a>,
}

/// A pending write reads `rest`, and the pipe's drop cancels it. This empty `Drop` (no
/// `#[may_dangle]`) makes the borrow checker require the input to be live at that drop. It is a field's,
/// not `Feed`'s own, so that the pipe can be moved out of a `Feed`.
struct InputBorrow<'a>(PhantomData<&'a [u8]>);

impl Drop for InputBorrow<'_> {
    fn drop(&mut self) {}
}

/// How far the input got.
#[derive(Default)]
pub(crate) struct InputProgress {
    /// The bytes that went into the pipe.
    written: usize,
    /// Whether the stdin end was given back to the child.
    open: bool,
}

/// A pipe read to EOF, and what came out of it.
struct Drain<R> {
    pipe: Option<R>,
    collected: Collected,
}

/// What one output stream yielded: the bytes read, and the failure that ended it, if one did.
pub(crate) struct Collected {
    pub(crate) bytes: Vec<u8>,
    pub(crate) error: Option<io::Error>,
}

/// How each stream of a `communicate` ended, for [`merge`].
pub(crate) struct Finished {
    /// How far the input got, also when stdin failed after some of it.
    pub(crate) input: InputProgress,
    pub(crate) stdin: io::Result<()>,
    pub(crate) stdout: Collected,
    pub(crate) stderr: Collected,
}

#[derive(Clone, Copy)]
enum Slot {
    Stdin,
    Stdout,
    Stderr,
}

/// What one turn of the loop did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// Every stream has ended: there is nothing left to serve.
    Closed,
    /// Served the streams that were ready.
    Served,
    /// No stream was ready in the time given.
    Idle,
}

/// The end of a pump's loop.
struct Ended {
    /// Whether every stream was served to its end, so that the wait for the exit is next: not at the deadline,
    /// and not after a failed pump.
    served: bool,
    pump_error: Option<io::Error>,
    finished: Finished,
}

impl<'a> Pump<'a, platform::Writer, platform::Reader> {
    /// Takes the child's three ends. Fails, taking none, if there is input and no stdin for it.
    fn take(child: &mut Child, input: Option<&'a [u8]>) -> Result<Self, Error> {
        #[cfg(test)]
        if let Some(error) = crate::child::spawn::failure::seams::take_pump_failure() {
            return Err(error);
        }
        let stdin = child.take_stdin_writer();
        if input.is_some() && stdin.is_none() {
            return Err(input_without_stdin());
        }
        let stdout = child.take_reader(Fd::STDOUT);
        let stderr = child.take_reader(Fd::STDERR);
        Ok(Pump::new(stdin, input.unwrap_or(&[]), stdout, stderr))
    }

    /// Moves bytes until every stream has ended or `deadline` passes, with one turn at least. Fails only
    /// when the wait for a stream does.
    fn run(&mut self, deadline: Option<Instant>) -> io::Result<RunOutcome<()>> {
        let closed = crate::wait::rearm_until(deadline, |remaining| {
            Ok::<_, io::Error>((self.turn(remaining)? == Turn::Closed).then_some(()))
        })?;
        Ok(closed.map_or(RunOutcome::DeadlinePassed, RunOutcome::Done))
    }

    /// [`run`](Self::run), awaited: each turn does not block, and as in `run` there is at least one. A turn
    /// that moved bytes yields, so that a child that never stops writing does not keep the thread.
    #[cfg(feature = "tokio")]
    async fn run_async(&mut self, deadline: Option<Instant>) -> io::Result<RunOutcome<()>> {
        use std::time::Duration;
        loop {
            let turn = self.turn(Some(Duration::ZERO))?;
            match turn {
                Turn::Closed => return Ok(RunOutcome::Done(())),
                _ if crate::tokio::drive::remaining(deadline) == Some(Duration::ZERO) => {
                    return Ok(RunOutcome::DeadlinePassed)
                }
                Turn::Served => ::tokio::task::yield_now().await,
                Turn::Idle => self.ready(deadline).await?,
            }
        }
    }

    /// Ends the pump, whose loop answered `ran`. At a deadline the open ends go back to `pipes`, as they
    /// were taken: closing stdin would make cut input look whole to the child, and closing an output can
    /// kill the writer. Otherwise every end is closed, so the child sees EOF, or a broken pipe.
    fn end(mut self, ran: io::Result<RunOutcome<()>>, pipes: &mut BTreeMap<Fd, ParentEnd>) -> Ended {
        if matches!(ran, Ok(RunOutcome::DeadlinePassed)) {
            self.give_back(pipes);
        }
        Ended {
            served: matches!(ran, Ok(RunOutcome::Done(()))),
            pump_error: ran.err(),
            finished: self.finish(),
        }
    }

    /// Stops serving the open ends and puts them in `pipes`. One that cannot be restored is closed, and its
    /// stream fails.
    fn give_back(&mut self, pipes: &mut BTreeMap<Fd, ParentEnd>) {
        self.settle();
        if let Some(Feed { pipe, .. }) = self.feed.take() {
            match platform::writer_end(pipe) {
                Ok(end) => {
                    self.input.open = true;
                    pipes.insert(Fd::STDIN, ParentEnd::Writer(end));
                }
                Err(e) => self.stdin_error = Some(e),
            }
        }
        for (fd, drain) in [(Fd::STDOUT, &mut self.stdout), (Fd::STDERR, &mut self.stderr)] {
            match drain.pipe.take().map(platform::reader_end) {
                Some(Ok(end)) => _ = pipes.insert(fd, ParentEnd::Reader(end)),
                Some(Err(e)) => drain.collected.error = Some(e),
                None => {}
            }
        }
    }
}

impl<'a, W, R> Pump<'a, W, R> {
    /// An end that cannot be made ready is closed and its stream fails.
    fn assemble(
        stdin: Option<PipeWriter>,
        input: &'a [u8],
        stdout: Option<PipeReader>,
        stderr: Option<PipeReader>,
        open_writer: impl FnOnce(PipeWriter) -> io::Result<W>,
        open_reader: impl Fn(PipeReader) -> io::Result<R>,
    ) -> Self {
        let mut stdin_error = None;
        // With no input, closing the pipe at once is the child's EOF.
        let feed = stdin.filter(|_| !input.is_empty()).and_then(|pipe| {
            open_writer(pipe)
                .map(|pipe| Feed {
                    pipe,
                    rest: input,
                    _borrow: InputBorrow(PhantomData),
                })
                .map_err(|e| stdin_error = Some(e))
                .ok()
        });
        Pump {
            feed,
            input: InputProgress::default(),
            stdin_error,
            stdout: Drain::open(stdout, &open_reader),
            stderr: Drain::open(stderr, &open_reader),
        }
    }

    /// Takes the result of one write of the input: the bytes written. The end closes with the last
    /// of the input, so the child sees EOF then.
    fn wrote(&mut self, written: io::Result<usize>) {
        let Some(feed) = &mut self.feed else { return };
        match written {
            Ok(n) => {
                self.input.written += n;
                feed.rest = &feed.rest[n..];
                if feed.rest.is_empty() {
                    self.feed = None;
                }
            }
            // The child stopped reading: end of input, as Python's `subprocess.communicate` treats it.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => self.feed = None,
            Err(e) => {
                self.stdin_error = Some(e);
                self.feed = None;
            }
        }
    }

    /// Whether no stream is open any more.
    fn is_closed(&self) -> bool {
        self.feed.is_none() && self.stdout.pipe.is_none() && self.stderr.pipe.is_none()
    }

    fn finish(self) -> Finished {
        Finished {
            input: self.input,
            stdin: self.stdin_error.map_or(Ok(()), Err),
            stdout: self.stdout.collected,
            stderr: self.stderr.collected,
        }
    }
}

impl<R> Drain<R> {
    fn open(pipe: Option<PipeReader>, open_reader: impl Fn(PipeReader) -> io::Result<R>) -> Self {
        let mut error = None;
        let pipe = pipe.and_then(|pipe| open_reader(pipe).map_err(|e| error = Some(e)).ok());
        Drain {
            pipe,
            collected: Collected {
                bytes: Vec::new(),
                error,
            },
        }
    }
}

impl Collected {
    /// Takes the result of one read: the bytes read, held in `chunk`. Whether the stream is still
    /// open: `Ok(0)` is its EOF (the caller maps the platform's own EOF to it), and an error ends it.
    fn took(&mut self, read: io::Result<usize>, chunk: &[u8]) -> bool {
        match read {
            Ok(0) => false,
            Ok(n) => {
                self.bytes.extend_from_slice(&chunk[..n]);
                true
            }
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }
}

#[cfg(test)]
#[path = "pump_common_tests.rs"]
mod pump_common_tests;
#[cfg(all(test, unix))]
#[path = "pump_tests.rs"]
mod pump_tests;
#[cfg(test)]
#[path = "pump_timeout_tests.rs"]
pub(crate) mod pump_timeout_tests;
