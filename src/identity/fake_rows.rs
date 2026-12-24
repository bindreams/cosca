//! The rows of one call kind of a fake kernel, for the fakes that look their answers up by what is asked
//! about.

use std::sync::{Arc, Mutex};

/// The rows of one call kind: what each answers for, and the answer. A row answers once; an
/// `every` row answers each call no row of the kind answers.
pub(super) struct Rows<A, T> {
    once: Mutex<Vec<(A, T)>>,
    every: Mutex<Vec<(A, EveryAnswer<T>)>>,
}

/// What an `every` row makes at each call it answers.
type EveryAnswer<T> = Arc<dyn Fn() -> T + Send + Sync>;

impl<A: PartialEq, T> Rows<A, T> {
    pub(super) fn new() -> Self {
        Rows {
            once: Mutex::new(Vec::new()),
            every: Mutex::new(Vec::new()),
        }
    }

    /// Adds a row. Through a shared reference, so a row can be stated after the kernel is shared.
    pub(super) fn push(&self, asked: A, answer: T) {
        self.once
            .lock()
            .expect("no thread panics holding the rows")
            .push((asked, answer));
    }

    /// Adds an `every` row for `asked`, in place of the one it had.
    #[cfg(target_os = "macos")]
    pub(super) fn push_every(&self, asked: A, answer: impl Fn() -> T + Send + Sync + 'static) {
        let mut rows = self.every.lock().expect("no thread panics holding the rows");
        rows.retain(|(row, _)| *row != asked);
        rows.push((asked, Arc::new(answer)));
    }

    /// Whether every once row has answered. An `every` row is never left over.
    pub(super) fn spent(&self) -> bool {
        self.once.lock().expect("no thread panics holding the rows").is_empty()
    }

    /// The first row for `asked`, which it removes; else the first `every` row for it. An `every`
    /// answer runs with no lock held, so one that panics or takes rows itself leaves the rows usable.
    pub(super) fn take(&self, asked: &A) -> Option<T> {
        {
            let mut rows = self.once.lock().expect("no thread panics holding the rows");
            if let Some(at) = rows.iter().position(|(row, _)| row == asked) {
                return Some(rows.remove(at).1);
            }
        }
        let answer = self
            .every
            .lock()
            .expect("no thread panics holding the rows")
            .iter()
            .find(|(row, _)| row == asked)
            .map(|(_, answer)| Arc::clone(answer))?;
        Some(answer())
    }
}
