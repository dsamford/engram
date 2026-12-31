//! The memos a thread keeps for one run of a statement ([`super::Run`]), so that its later
//! rows find what an earlier one worked out: every one of them is declared here, and all go
//! together, as the run ends.
//!
//! ONE LIST, SO THAT NONE IS FORGOTTEN. What declares a memo below is what lets it go
//! ([`let_go`]). A memo is keyed by its run, so no other run is ever answered from it; but
//! one that only made way at its next use would stand, with whole nodes in it, on a thread
//! that waits for a client. A test reads the source of this crate and of the evaluator, and
//! names every other `thread_local!` that can hold more than a number:
//! `tests/what_a_thread_keeps_of_a_statement_goes_as_it_ends.rs`.
//!
//! Those of them its statement is charged for go before it is refused for want of their
//! room, and the run goes on ([`super::let_go_of_run_memos`]).
//!
//! WHEN THEY GO. On the statement's own thread as its outermost scope ends, however it ends
//! ([`ended`]). A helper keeps them from one part of a run to its next, which is what they
//! are for: they go with its thread, which the server's helpers' ends with the call that
//! runs the parts, and on a thread an executor keeps, as it begins a part of another run or
//! a statement of its own ([`keep_for`]).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use super::{
    BoundRow, CarriedEnds, DecorrProfile, Hop0Memo, MiddleMemo, NearSet, PathTails, PinnedWalks, SparseCarried,
};
use crate::site::SiteKey;

/// Declares the memos, and [`let_go`] of every one of them. Each is empty as its type's
/// default is.
macro_rules! run_memos {
    ($($(#[$said:meta])* $name:ident: $of:ty = $empty:expr;)*) => {
        thread_local! {
            $($(#[$said])* pub(super) static $name: RefCell<$of> = const { RefCell::new($empty) };)*
        }

        /// Lets go of every memo of a run this thread keeps, but one in use further up this
        /// thread's stack, which stays until the next time. What a row still reads of one
        /// stays with the row.
        pub(super) fn let_go() {
            $(
                // Out of its place first, and dropped after.
                let held = $name.try_with(|m| m.try_borrow_mut().map(|mut m| std::mem::take(&mut *m)));
                drop(held);
            )*
        }
    };
}

run_memos! {
    /// The walks of a comprehension's pattern from a start it was pinned to.
    PINNED_WALKS: PinnedWalks = PinnedWalks::new();
    /// The far halves of the paths joined at their middle. Each worker of a parallel stage
    /// builds its own and shares nothing.
    MIDDLE_JOIN: MiddleMemo = (0, BTreeMap::new());
    /// The last trees the shortest paths were answered from that their graph could not keep.
    LAST_TREES: super::last_tree::LastTrees = [None, None];
    /// The ends of a first hop that its WHERE let through, by start.
    HOP0_MEMO: Hop0Memo = Vec::new();
    /// The nodes near a few known ends (`near_set`).
    NEAR_SETS: Vec<NearSet> = Vec::new();
    /// The ends a hop to a few known ends carries back to the hop before it.
    CARRIED_ENDS: CarriedEnds = Vec::new();
    /// The ends a hop over a sparse type carries back to the hop before it.
    SPARSE_ENDS: SparseCarried = Vec::new();
    /// How often this era of the run has reached a comprehension.
    COMPREHENSIONS_SEEN: (u64, BTreeMap<SiteKey, u32>) = (0, BTreeMap::new());
    /// Which of a comprehension's bindings move from row to row.
    DECORR_PROFILE: DecorrProfile = (0, BTreeMap::new());
    /// How often a comprehension has been answered from the memo: a direct count of the
    /// repetition that makes grouping worth its enumeration.
    DECORR_REPEATS: (u64, BTreeMap<SiteKey, u32>) = (0, BTreeMap::new());
    /// What each path costs past its first hop, from either end.
    PATH_TAILS: PathTails = Vec::new();
    /// How many relationships the last bound node asked about has.
    BOUND_ROW: Option<BoundRow> = None;
    /// The nodes of the last picture of the schema (`db.schema.visualization`), by id, and
    /// what they are charged.
    PICTURE_NODES: Option<(BTreeMap<u64, engram_cypher::Value>, crate::stmt_memory::Charge)> = None;
}

thread_local! {
    /// The generation of the run this thread's memos are of; 0 where it keeps none.
    static KEPT_FOR: Cell<u64> = const { Cell::new(0) };
}

/// This thread works for the run `generation` from here: what it kept for another goes.
pub(super) fn keep_for(generation: u64) {
    let was = KEPT_FOR.with(Cell::get);
    if was == generation {
        return;
    }
    if was != 0 {
        super::let_go_of_statement_memos();
    }
    KEPT_FOR.with(|k| k.set(generation));
}

/// The statement of this thread's own has ended: nothing kept for it stays. A helper that
/// ran one inside its part of the run `part_of` goes on for that run.
pub(super) fn ended(part_of: Option<u64>) {
    super::let_go_of_statement_memos();
    KEPT_FOR.with(|k| k.set(part_of.unwrap_or(0)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Graph;
    use engram_cypher::Value;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn one() {
        COMPREHENSIONS_SEEN.with(|m| m.borrow_mut().1.insert(SiteKey::unasked(1), 1));
    }

    fn kept() -> usize {
        COMPREHENSIONS_SEEN.with(|m| m.borrow().1.len())
    }

    /// A thread that outlives the calls it helps keeps a run's memos for the run's next part,
    /// and none of them once it works for another.
    #[test]
    fn a_kept_threads_memos_serve_the_next_part_of_their_run_and_go_with_another() {
        keep_for(7);
        one();
        keep_for(7);
        assert_eq!(kept(), 1, "the run's next part finds what the thread kept for it");
        keep_for(8);
        assert_eq!(kept(), 0, "a part of another run finds nothing kept for the one before");
        one();
        ended(Some(8));
        assert_eq!(kept(), 0, "a statement's end lets go of the memos");
        // It goes on for run 8, so what it keeps from here is that run's.
        one();
        keep_for(8);
        assert_eq!(kept(), 1);
        ended(None);
        assert_eq!(kept(), 0);
    }

    fn node(g: &Graph, label: &str, id: i64) -> u64 {
        g.create_node(&[label.to_string()], &BTreeMap::from([("id".to_string(), Value::Int(id))])).expect("a node")
    }

    fn join(g: &Graph, from: u64, kind: &str, to: u64) {
        g.create_rel(from, kind, to, &BTreeMap::new()).expect("a relationship");
    }

    /// The first value of the answer, and how often `what` was counted.
    fn told(g: &Graph, q: &str, what: &str) -> (Value, u64) {
        let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (out, trace) = engram_observe::with_trace(|| crate::run_stmt(g, &stmt, BTreeMap::new()));
        let out = out.unwrap_or_else(|e| panic!("run `{q}`: {e}"));
        (out.rows[0][0].clone(), trace.counters().get(what).copied().unwrap_or(0))
    }

    /// Every row but the first few takes back the walk of a start an earlier row was pinned to,
    /// and none of the walks is there once the statement has ended.
    #[test]
    fn a_comprehensions_pinned_walks_go_with_their_statement() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let wide: Vec<u64> = (0..10).map(|k| node(&g, "Wide", k)).collect();
        for k in 0..10 {
            let start = node(&g, "Start", k);
            wide.iter().for_each(|w| join(&g, start, "STEP", *w));
        }
        let _ = g.warm();
        let q = "UNWIND [0, 1] AS least UNWIND range(0, 9) AS x \
                 RETURN sum(reduce(n = 0, i IN [(a:Start)-[:STEP]->(b:Wide) WHERE a.id = x AND b.id >= least | b.id] | n + 1)) AS n";
        let (n, reused) = told(&g, q, "interp.comprehension reused the walk of a start it was pinned to before");
        assert_eq!(n, Value::Int(190));
        assert!(reused > 0, "no walk was kept and used again, so this shows nothing");
        assert_eq!(PINNED_WALKS.with(|m| m.borrow().walks.len()), 0, "a statement's pinned walks go as it ends");
    }

    /// The far half of a path whose end repeats is kept for the statement's rows and for no
    /// longer.
    #[test]
    fn a_path_joined_at_its_middle_leaves_no_far_half_behind() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let hub = node(&g, "Hub", 0);
        let fars: Vec<u64> = (0..10).map(|z| node(&g, "Far", z)).collect();
        let ends: Vec<u64> = (0..100).map(|e| node(&g, "End", e)).collect();
        for i in 0..2_000i64 {
            let mid = node(&g, "Mid", i);
            if (i / 100) % 10 == 0 {
                join(&g, hub, "A", mid);
            }
            join(&g, mid, "C", ends[(i % 100) as usize]);
        }
        for (e, end) in ends.iter().enumerate() {
            join(&g, *end, "D", fars[e % 10]);
        }
        g.set_degree_table_after(0);
        let _ = g.warm();
        for q in [
            "MATCH (h:Hub)-[:A]->(m) RETURN count(m)",
            "MATCH (m:Mid)<-[:A]-(h) RETURN count(h)",
            "MATCH (m)-[:C]->(e:End) RETURN count(m)",
            "MATCH (e:End)<-[:C]-(m) RETURN count(m)",
            "MATCH (e:End)-[:D]->(z) RETURN count(z)",
            "MATCH (z:Far)<-[:D]-(e) RETURN count(e)",
        ] {
            told(&g, q, "");
            told(&g, q, "");
        }
        let q = "MATCH (z:Far), (h:Hub {id: 0}) MATCH (z)<-[:D]-(e:End)<-[:C]-(m:Mid)<-[:A]-(h) RETURN count(m) AS n";
        told(&g, q, "");
        let (n, built) = told(&g, q, "interp.middle join built its far half once for a repeated end");
        assert_eq!(n, Value::Int(200));
        assert_eq!(built, 1, "no far half was built, so this shows nothing");
        assert_eq!(MIDDLE_JOIN.with(|m| m.borrow().1.len()), 0, "a statement's far halves go as it ends");
    }

    /// Given up for the statement's rows, a memo is off its statement's meter, also where a row
    /// is still reading it, and then on the server's total until that row is done; what was
    /// found too large stays known, and no row tries it again.
    #[test]
    fn what_is_given_up_is_what_is_charged_and_not_what_was_learned() {
        use super::super::{MiddleSlot, let_go_of_run_memos};
        use crate::memo_held::{MemoHeld, SharedHeld};
        use crate::stmt_memory::statement_bytes;
        use std::sync::Arc;
        let _alone = crate::stmt_memory::alone();
        let meter = crate::stmt_memory::test_meter(38);
        let others = statement_bytes();
        crate::stmt_memory::with_meter(Some(Arc::clone(&meter)), || {
            let site = SiteKey::unasked(1);
            let reads = SharedHeld::new(MemoHeld::of(1 << 20).expect("nothing bounds it"));
            let kept_half = MiddleSlot::Built {
                groups: Arc::new(BTreeMap::new()),
                held: reads.clone(),
            };
            MIDDLE_JOIN.with(|m| {
                let mut m = m.borrow_mut();
                m.1.insert((site, 1), kept_half);
                m.1.insert((site, 2), MiddleSlot::TooBig);
            });
            one();
            // And one no row reads.
            super::super::keep_a_run_memo_for_test(MemoHeld::of(1 << 21).expect("nothing bounds it"));
            assert_eq!((meter.held(), statement_bytes() - others), (3 << 20, 3 << 20));
            assert!(let_go_of_run_memos(), "none was in use");
            assert_eq!(meter.held(), 0, "a far half a row still reads is on its statement's meter no longer");
            assert_eq!(
                statement_bytes() - others,
                1 << 20,
                "what a row still reads of a memo given up stands on the server's total"
            );
            drop(reads);
            assert_eq!(statement_bytes(), others, "and is off it as the row is done");
            MIDDLE_JOIN.with(|m| {
                let m = m.borrow();
                assert!(matches!(m.1.get(&(site, 1)), Some(MiddleSlot::Seen(0, 0))));
                assert!(
                    matches!(m.1.get(&(site, 2)), Some(MiddleSlot::TooBig)),
                    "a far half found too large is not built again"
                );
                assert!(!let_go_of_run_memos(), "one in use is told of");
            });
            assert_eq!(kept(), 1, "how often a comprehension was reached is known on");
        });
        let_go();
    }

    /// One a frame further up is using stays, and nothing fails.
    #[test]
    fn a_memo_in_use_is_left_where_it_is() {
        one();
        COMPREHENSIONS_SEEN.with(|m| {
            let using = m.borrow();
            let_go();
            assert_eq!(using.1.len(), 1);
        });
        let_go();
        assert_eq!(kept(), 0);
    }
}
