//! A composite's catch-up carries the nodes of its label written since its
//! stamp up to an eighth of its entries, never fewer than 4,096 (ledger
//! L-2679), and derives past that.
//!
//! Bounded at 4,096 whatever its size, a large composite beside a writer of
//! its label was derived again whenever a derivation outlasted the writer's
//! pause: the nodes written meanwhile passed the bound, and the next catch-up
//! derived it again.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use engram_graph::{Graph, run_stmt};

const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";

/// The composite's entries: an eighth of them is past the floor of 4,096.
const NODES: i64 = 48_000;

fn run(g: &Graph, src: &str) {
    run_stmt(g, &engram_cypher::parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e:?}"));
}

/// The ids the composite over `:C (a, b)` answers for `(a, b)`, and what the
/// probe counted.
fn probe(g: &Graph, a: &str, b: &str) -> (Option<Vec<u64>>, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| {
        g.index_probe_composite("C", &["a".to_string(), "b".to_string()], &[Value::Str(a.into()), Value::Str(b.into())], None)
            .expect("the probe")
    })
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `NODES` `:C {a, b}` under the composite `(a, b)`, made current once.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX c_ab FOR (v:C) ON (v.a, v.b)");
    run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:C {{a: 'a' + toString(i % 100), b: 'b' + toString(i)}})", NODES - 1));
    let (ids, c) = probe(&g, "a7", "b7");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the fixture: the pair's node");
    assert_eq!(count(&c, DERIVED), 1, "the fixture: the composite was not derived first: {c:?}");
    g
}

/// MORE THAN THE FLOOR, UNDER AN EIGHTH: 4,500 nodes of the label written
/// since the stamp are carried, and the new pair is answered; 8,000 more,
/// past an eighth of the composite, derive it again.
#[test]
fn a_large_composite_carries_more_nodes_than_the_floor_and_derives_past_an_eighth() {
    let g = world();
    run(&g, "UNWIND range(0, 4499) AS i CREATE (:C {a: 'new', b: 'n' + toString(i)})");
    let (ids, c) = probe(&g, "new", "n4499");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the carried composite did not answer a node written since its stamp");
    assert_eq!(
        (count(&c, CARRIED), count(&c, DERIVED)),
        (1, 0),
        "a composite of {NODES} entries was derived again where a carry reads less: 4,500 nodes written: {c:?}"
    );
    run(&g, "UNWIND range(0, 7999) AS i CREATE (:C {a: 'more', b: 'm' + toString(i)})");
    let (ids, c) = probe(&g, "more", "m7999");
    assert_eq!(ids.map(|v| v.len()), Some(1), "the derived composite did not answer a node written since its stamp");
    assert_eq!(count(&c, DERIVED), 1, "past an eighth of the composite its catch-up was not a derivation: {c:?}");
}
