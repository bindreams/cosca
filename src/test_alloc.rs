//! The lib tests' global allocator: it tells a test what its own thread allocated, held and freed.
//! Other threads' allocations are not seen.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// What this thread allocated while [`measured`] ran a body.
#[derive(Clone, Copy, Default)]
pub(crate) struct Usage {
    /// Bytes allocated less bytes freed, so far.
    live: isize,
    /// The most bytes live at once.
    pub(crate) peak: usize,
    pub(crate) allocations: usize,
    /// The size asked for by the latest allocation.
    pub(crate) last_size: usize,
    pub(crate) reallocations: usize,
}

impl Usage {
    fn grow(&mut self, bytes: usize) {
        self.live += bytes as isize;
        self.peak = self.peak.max(self.live.max(0) as usize);
    }

    fn shrink(&mut self, bytes: usize) {
        self.live -= bytes as isize;
    }
}

/// The block [`zeroed_when_dropped`] looks for in `dealloc`.
#[derive(Clone, Copy)]
enum Watch {
    Off,
    /// The first `len` bytes of `block` are to be read when it is freed.
    For {
        block: *const u8,
        len: usize,
    },
    Freed {
        zeroed: bool,
    },
}

thread_local! {
    static USAGE: Cell<Option<Usage>> = const { Cell::new(None) };
    static WATCH: Cell<Watch> = const { Cell::new(Watch::Off) };
}

/// Run `body`, and say what this thread allocated while it ran.
pub(crate) fn measured<T>(body: impl FnOnce() -> T) -> (T, Usage) {
    USAGE.set(Some(Usage::default()));
    let result = body();
    let usage = USAGE.take().expect("`measured` does not nest");
    (result, usage)
}

/// Drop `owner`, and say whether the bytes `bytes` names in it were all zero when their block was
/// freed. `None` if that block was not freed by this thread, or was moved by a reallocation first.
pub(crate) fn zeroed_when_dropped<T>(owner: T, bytes: impl FnOnce(&T) -> &[u8]) -> Option<bool> {
    let watched = bytes(&owner);
    WATCH.set(Watch::For {
        block: watched.as_ptr(),
        len: watched.len(),
    });
    drop(owner);
    match WATCH.replace(Watch::Off) {
        Watch::Freed { zeroed } => Some(zeroed),
        Watch::For { .. } | Watch::Off => None,
    }
}

// The allocator =====

// Nothing here may allocate or panic: it records, and the test asserts.

struct Recording;

fn record(change: impl FnOnce(&mut Usage)) {
    _ = USAGE.try_with(|cell| {
        if let Some(mut usage) = cell.get() {
            change(&mut usage);
            cell.set(Some(usage));
        }
    });
}

// SAFETY: every method forwards to `System` with the arguments it was given.
unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller's contract of `GlobalAlloc::alloc`.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            record(|usage| {
                usage.allocations += 1;
                usage.last_size = layout.size();
                usage.grow(layout.size());
            });
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|usage| usage.shrink(layout.size()));
        _ = WATCH.try_with(|watch| match watch.get() {
            Watch::For { block, len } if block == ptr.cast_const() && len <= layout.size() => {
                // SAFETY: the block is still allocated, `len` is within it, and these bytes were
                // initialised when `zeroed_when_dropped` borrowed them as a slice.
                let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
                watch.set(Watch::Freed {
                    zeroed: bytes.iter().all(|&byte| byte == 0),
                });
            }
            Watch::For { .. } | Watch::Freed { .. } | Watch::Off => {}
        });
        // SAFETY: as the caller's contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: as the caller's contract of `GlobalAlloc::realloc`.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            record(|usage| {
                usage.reallocations += 1;
                usage.shrink(layout.size());
                usage.grow(new_size);
            });
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Recording = Recording;
