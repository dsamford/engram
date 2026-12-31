//! How many batches of its `CALL { .. } IN TRANSACTIONS` the running statement has committed.
//!
//! They stand, whatever ends the statement afterwards: whoever answers it says so. Kept by the
//! thread the statement runs on, which commits every batch itself, until it is taken.

use std::cell::Cell;

/// Batches committed, and the rows they were run for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchesCommitted {
    /// How many.
    pub batches: u64,
    /// The rows of all of them.
    pub rows: u64,
}

thread_local! {
    static DONE: Cell<BatchesCommitted> = const { Cell::new(BatchesCommitted { batches: 0, rows: 0 }) };
}

/// A batch of `rows` rows has committed.
pub(crate) fn note(rows: usize) {
    DONE.with(|d| {
        let had = d.get();
        d.set(BatchesCommitted { batches: had.batches + 1, rows: had.rows + rows as u64 });
    });
}

/// What was committed on this thread since this was last asked.
pub fn take_batches_committed() -> BatchesCommitted {
    DONE.with(Cell::take)
}
