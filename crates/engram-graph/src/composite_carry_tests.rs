//! A composite's catch-up beside a writer in flight (ledger L-2554): the
//! nodes it carries are read at the store's present, above the stamp the
//! writer holds the catch-up's publish below, so a commit that finished while
//! the writer was in flight is in the composite it serves; and it is
//! published at the held stamp still, so the next catch-up reads those nodes
//! again.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{Graph, run_stmt};

const COMPOSITE_CARRIED: &str = "graph.composite index carried its own label's written nodes";
const HELD: &str = "graph.composite carry read above a stamp a writer in flight held below its logs";

type Counters = BTreeMap<String, u64>;

fn run(g: &Graph, src: &str) {
    run_stmt(g, &engram_cypher::parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e:?}"));
}

/// The ids the declared composite over `:C (a, b)` answers for `(a, b)`,
/// and the counters the probe moved.
fn probe(g: &Graph, a: &str, b: &str) -> (Option<Vec<u64>>, Counters) {
    engram_observe::with_counters(|| {
        g.index_probe_composite(
            "C",
            &["a".to_string(), "b".to_string()],
            &[Value::Str(a.into()), Value::Str(b.into())],
            None,
        )
        .expect("the probe")
    })
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A WRITER IN FLIGHT BESIDE A FINISHED COMMIT. Six hundred `:C`, a declared
/// composite over `(a, b)`, warmed by two probes. A writer registers in the
/// write fence and stays in flight; then the session commits a `:C` of a new
/// tuple, stamped above the writer's registration; then the session probes
/// the tuple. The catch-up's stamp is held below the writer, below the
/// session's commit: the node, read at that stamp, was not there. It is
/// read at the present, and the probe answers it; the composite is
/// published at the held stamp, and the carry is counted as held.
#[test]
fn a_carry_beside_a_writer_in_flight_serves_a_finished_commit_and_publishes_below_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX c_ab FOR (n:C) ON (n.a, n.b)");
    g.begin_txn().expect("begin the corpus");
    run(&g, "UNWIND range(0, 599) AS i CREATE (:C {i: i, a: 'a' + toString(i), b: 'b' + toString(i)})");
    g.commit_txn().expect("commit the corpus");
    for pass in ["cold", "warm"] {
        let (ids, _) = probe(&g, "a5", "b5");
        assert_eq!(ids.map(|v| v.len()), Some(1), "the {pass} probe of a tuple the corpus holds");
    }
    // A writer registered in the fence, as a commit is from before it
    // publishes until it has recorded, and in flight past the session's
    // commit.
    let (held, _) = g.commit_fence();
    let held_at = held.at.expect("a registered writer");
    g.begin_txn().expect("begin the session's commit");
    let props = BTreeMap::from([
        ("a".to_string(), Value::Str("a-new".into())),
        ("b".to_string(), Value::Str("b-new".into())),
    ]);
    let id = g.create_node(&["C".to_string()], &props).expect("the session's node");
    g.commit_txn().expect("the session's commit");
    let after = g.store.now_ts();
    let (ids, c) = probe(&g, "a-new", "b-new");
    let key: Vec<u32> = vec![
        g.token_peek("lbl:", &g.labels, "C").expect("the label"),
        g.token_peek("prop:", &g.props, "a").expect("a"),
        g.token_peek("prop:", &g.props, "b").expect("b"),
    ];
    let published = g.composite_slot_unstamped(&key).load().map(|s| s.at);
    drop(held);
    assert!(after > held_at, "the session's commit, at or below {after}, is not past the writer's {held_at}");
    assert_eq!(ids, Some(vec![id]), "the session's own node, the probe beside the writer: {c:?}");
    assert!(count_of(&c, COMPOSITE_CARRIED) > 0, "the probe did not carry the written node: {c:?}");
    assert!(count_of(&c, HELD) > 0, "the carry was not counted as held below its logs: {c:?}");
    assert!(
        published.is_some_and(|at| at <= held_at),
        "the composite was published at {published:?}, not at or below the writer's {held_at}"
    );
    // The writer gone, the next probe catches up from the held stamp and
    // answers the same.
    let (ids, _) = probe(&g, "a-new", "b-new");
    assert_eq!(ids, Some(vec![id]), "the session's own node, the writer gone");
}
