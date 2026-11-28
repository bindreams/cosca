//! A future that resolves when a waitable handle (a process, an event) is signalled, with no thread
//! of ours parked on it: the Windows exit waits of the async API. tokio's own child wait
//! (`process/windows.rs`) has this shape.
//! `RegisterWaitForSingleObject` queues the handle with the OS's wait threads, which watch up to 63
//! handles each, and the callback completes a oneshot. As in tokio's own, the registration has no
//! timeout: a bounded wait is this future under tokio's timer ([`arm_at`](crate::tokio::wait::arm_at)),
//! on tokio's clock.

use std::ffi::c_void;
use std::future::Future;
use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
use std::pin::Pin;
use std::task::{Context, Poll};

use ::tokio::sync::oneshot;
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Threading::{
    RegisterWaitForSingleObject, UnregisterWaitEx, INFINITE, WT_EXECUTEINWAITTHREAD, WT_EXECUTEONLYONCE,
};

use crate::error::win32_io_error;

/// A wait for a handle to be signalled, registered when this is made, and unregistered when it is
/// dropped, whether it was polled or not. It resolves once, and is not polled again after.
///
/// The wait owns a duplicate of the handle and its own heap callback state; the OS reaches nothing
/// the caller owns, so forgetting a wait (`mem::forget`) leaks a registration and a handle but
/// touches nothing freed. Dropping it unregisters, blocking until a running callback has returned,
/// so no callback runs after the drop.
#[must_use = "futures do nothing unless polled"]
pub(crate) struct RegisteredWait {
    rx: oneshot::Receiver<()>,
    wait_object: HANDLE,
    /// The callback's state: owned here, freed only after the unregistration.
    complete: *mut Option<oneshot::Sender<()>>,
    /// The duplicate the OS waits on. A field, so it drops after [`Drop::drop`] has unregistered.
    _handle: OwnedHandle,
}

// SAFETY: the raw pointer is the callback's state, which the callback reaches from an OS thread and
// which only `Drop` frees, after the unregistration. A wait handle is not tied to a thread.
unsafe impl Send for RegisteredWait {}

impl RegisteredWait {
    /// Register a wait for `handle`, with no timeout. An error is the duplication's or the
    /// registration's failure, with its Win32 code.
    pub(crate) fn register(handle: BorrowedHandle<'_>) -> io::Result<Self> {
        let handle = handle.try_clone_to_owned()?;
        let (tx, rx) = oneshot::channel();
        let complete = Box::into_raw(Box::new(Some(tx)));
        let mut wait_object = HANDLE::default();
        // SAFETY: `handle` is open and moves into the wait, which closes it after `Drop`'s
        // unregistration; `complete` is freed only after that. The callback is `extern "system"`
        // and never unwinds.
        let registered = unsafe {
            RegisterWaitForSingleObject(
                &mut wait_object,
                HANDLE(handle.as_raw_handle()),
                Some(callback),
                Some(complete.cast_const().cast()),
                INFINITE,
                WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE,
            )
        };
        if let Err(e) = registered {
            // SAFETY: the registration failed, so no callback can see `complete`.
            drop(unsafe { Box::from_raw(complete) });
            return Err(win32_io_error(e));
        }
        Ok(Self {
            rx,
            wait_object,
            complete,
            _handle: handle,
        })
    }
}

impl Future for RegisteredWait {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            // The sender is dropped only with this wait's state, after the last poll, so it is never
            // dropped unsent: a lost value is a bug, not a wake to answer.
            Poll::Ready(sent) => {
                sent.expect("a registered wait's sender is dropped only with its state");
                Poll::Ready(())
            }
        }
    }
}

impl Drop for RegisteredWait {
    fn drop(&mut self) {
        // SAFETY: `wait_object` is this wait's registration. `INVALID_HANDLE_VALUE` blocks until a
        // callback that is running has returned, so none can touch `complete` after this.
        let unregistered = unsafe { UnregisterWaitEx(self.wait_object, Some(INVALID_HANDLE_VALUE)) };
        match unregistered {
            // SAFETY: `complete` came from `Box::into_raw`, and nothing uses it now.
            Ok(()) => drop(unsafe { Box::from_raw(self.complete) }),
            // A callback may still run, so its state is left allocated.
            Err(e) => {
                let e = win32_io_error(e);
                log::warn!(
                    "UnregisterWaitEx failed ({report}); the wait's callback state is leaked",
                    report = crate::error::Report(&e)
                );
                debug_assert!(false, "UnregisterWaitEx failed: {e}");
            }
        }
    }
}

/// Runs on an OS wait thread, in place of a thread of ours: completes the oneshot. Does nothing
/// else, since it holds the wait thread (and so the `Drop` that unregisters) while it runs.
unsafe extern "system" fn callback(context: *mut c_void, _timer_fired: bool) {
    // SAFETY: `context` is the wait's `complete`, which outlives the callback (`Drop` unregisters
    // with a blocking wait before freeing it).
    let complete = unsafe { &mut *context.cast::<Option<oneshot::Sender<()>>>() };
    if let Some(tx) = complete.take() {
        _ = tx.send(());
    }
}

/// Resolve when any of `handles` (not empty) is signalled. The waits are registered with the OS,
/// so none holds a thread, and are unregistered when this is dropped. The wait has no bound of its
/// own: [`arm_at`](crate::tokio::wait::arm_at) bounds it.
pub(crate) async fn wait_any<'h>(handles: impl Iterator<Item = BorrowedHandle<'h>>) -> io::Result<()> {
    let mut waits = handles.map(RegisteredWait::register).collect::<io::Result<Vec<_>>>()?;
    debug_assert!(!waits.is_empty(), "no wait to be the first of");
    std::future::poll_fn(|cx| {
        for wait in &mut waits {
            if Pin::new(wait).poll(cx).is_ready() {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    })
    .await;
    Ok(())
}

#[cfg(test)]
#[path = "registered_wait_tests.rs"]
mod registered_wait_tests;
