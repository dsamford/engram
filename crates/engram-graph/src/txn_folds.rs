//! What this thread has folded of its open transaction's own writes, so that a later row, or
//! a later statement of the transaction, reads only the writes since.
//!
//! A fold is the transaction's and goes with it: as the thread commits it or rolls it back,
//! and, where that was another thread's to do, as this one's next statement ends or once it
//! has stood idle a while.

use std::cell::RefCell;

use crate::{ACTIVE_TXN, PendingRowCount, WrittenKeys, WrittenTuples};

thread_local! {
    /// The rows under a prefix, counted (`Graph::txn_row_delta`).
    pub(crate) static ROW_COUNTS: RefCell<Vec<PendingRowCount>> = const { RefCell::new(Vec::new()) };
    /// The nodes written, by the key an index of one property files them under
    /// (`Graph::txn_written_keyed_into`).
    pub(crate) static WRITTEN_KEYS: RefCell<Vec<WrittenKeys>> = const { RefCell::new(Vec::new()) };
    /// The nodes written, by the tuple a composite index files them under
    /// (`Graph::txn_written_in_tuple`).
    pub(crate) static WRITTEN_TUPLES: RefCell<Vec<WrittenTuples>> = const { RefCell::new(Vec::new()) };
}

/// Lets go of the folds of every transaction but `serial`'s.
fn keep_only(serial: Option<u64>) {
    ROW_COUNTS.with(|f| keep_of(&mut f.borrow_mut(), |e| Some(e.serial) == serial));
    WRITTEN_KEYS.with(|f| keep_of(&mut f.borrow_mut(), |e| Some(e.serial) == serial));
    WRITTEN_TUPLES.with(|f| keep_of(&mut f.borrow_mut(), |e| Some(e.serial) == serial));
}

fn keep_of<T>(folds: &mut Vec<T>, keeps: impl Fn(&T) -> bool) {
    folds.retain(keeps);
    if folds.is_empty() {
        *folds = Vec::new();
    }
}

/// A transaction ends on this thread, taken off it already: its folds go.
pub(crate) fn let_go() {
    keep_only(None);
}

/// A statement has ended on this thread: the folds of the transaction it ran in stay for the
/// transaction's next, and no other's.
pub(crate) fn let_go_of_others() {
    keep_only(ACTIVE_TXN.with(|t| t.borrow().as_ref().map(engram_store::Transaction::serial)));
}

/// Lets go of every fold the calling thread keeps. A thread that stands idle calls this, as
/// an engine worker does once it has stood idle a while: a transaction it ran statements of
/// may have ended on another thread. The next statement of one still open here folds its
/// writes again, to the same answers.
pub fn let_go_of_this_threads_folds() {
    let_go();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Graph;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn fold_of(g: &Graph, serial: u64) {
        ROW_COUNTS.with(|f| f.borrow_mut().push(PendingRowCount::new(serial, g.nodes, b"", 0)));
        WRITTEN_KEYS.with(|f| f.borrow_mut().push(WrittenKeys::new(serial, g.nodes, 1)));
        WRITTEN_TUPLES.with(|f| f.borrow_mut().push(WrittenTuples::new(serial, g.nodes, &[1])));
    }

    fn kept() -> [usize; 3] {
        [
            ROW_COUNTS.with(|f| f.borrow().len()),
            WRITTEN_KEYS.with(|f| f.borrow().len()),
            WRITTEN_TUPLES.with(|f| f.borrow().len()),
        ]
    }

    #[test]
    fn a_transactions_folds_go_as_it_ends_and_stay_until_then() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        // Its own statements leave them for its next.
        let txn = g.open_txn();
        let (txn, ()) = g.with_txn(txn, || {
            let serial = ACTIVE_TXN.with(|t| t.borrow().as_ref().map(engram_store::Transaction::serial));
            fold_of(&g, serial.expect("a transaction"));
            fold_of(&g, u64::MAX);
            let_go_of_others();
        });
        assert_eq!(kept(), [1, 1, 1], "the open transaction's folds stay, and no other's");
        g.commit_owned(txn).expect("commit");
        assert_eq!(kept(), [0, 0, 0], "a transaction's folds go as it commits");
        fold_of(&g, u64::MAX);
        g.rollback_owned(g.open_txn());
        assert_eq!(kept(), [0, 0, 0], "and as one is rolled back");
        // One another thread ended: this one's next statement lets go.
        fold_of(&g, u64::MAX);
        let q = engram_cypher::parse_statement("RETURN 1 AS n").expect("parse");
        crate::run_query(&g, &q, std::collections::BTreeMap::new()).expect("run");
        assert_eq!(kept(), [0, 0, 0], "a statement's end lets go of a transaction that is no longer here");
    }
}
