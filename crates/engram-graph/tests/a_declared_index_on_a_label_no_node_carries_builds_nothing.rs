//! A declared index whose label no node has ever carried builds nothing
//! (ledger L-2223).
//!
//! A look for the index of a label that was never minted fell back to the
//! partition-wide index of its property: a walk of every node of the
//! partition, for an index no seek of the label reads. The warm looks for
//! every declared index, and an application's schema declares indexes for
//! labels a deployment holds no node of. On a loaded server (9.5M nodes) a start
//! built one such index for each property those declarations name, every
//! node's record read each time, about 30 seconds apiece: about 30 of the 58
//! minutes its warm took under build 1042, with the follower's writes
//! dropped the while.
//!
//! A label never minted has no members, so nothing its index could hold
//! matches. The look answers that, as it does for a property never minted,
//! and builds nothing; the first node to carry the label mints it, and its
//! index is built at the next use.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILDS: &str = "graph.range index builds";
const STORE_BUILDS: &str = "index.builds";
const SCOPED: &str = "index.label-scoped builds";
const NOT_BUILT: &str = "graph.range index not built: no node has carried its label";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 3,000 `:Real` and 2,000 `:Other` nodes carrying `k` and `j`, and indexes
/// declared on `:Real` and on two labels no node carries, one of them a
/// composite.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(1, 3000) AS i CREATE (:Real {k: i, j: 'j' + toString(i % 7)})");
    rows(&g, "UNWIND range(1, 2000) AS i CREATE (:Other {k: i, j: 'x'})");
    ddl(&g, "CREATE INDEX real_k FOR (n:Real) ON (n.k)");
    ddl(&g, "CREATE INDEX ghost_k FOR (n:Ghost) ON (n.k)");
    ddl(&g, "CREATE INDEX ghost_kj FOR (n:Ghost) ON (n.k, n.j)");
    ddl(&g, "CREATE INDEX phantom_j FOR (n:Phantom) ON (n.j)");
    g
}

/// THE WARM BUILDS THE INDEX OF THE LABEL THAT HAS NODES AND NO OTHER: no
/// walk of the partition for `:Ghost`'s or `:Phantom`'s, and nothing held
/// for them.
#[test]
fn the_warm_builds_no_index_for_a_label_no_node_carries() {
    let g = corpus();
    let (_, trace) = engram_observe::with_trace(|| g.warm());
    let c = trace.counters();
    assert_eq!(count(c, SCOPED), 1, "the premise: `:Real`'s index is built over its members: {c:#?}");
    assert_eq!(
        count(c, STORE_BUILDS),
        1,
        "the warm built an index beside `:Real`'s: a partition-wide one, every node read, for a label no node carries: {c:#?}"
    );
    assert_eq!(count(c, BUILDS), 1, "{c:#?}");
    assert!(count(c, NOT_BUILT) >= 2, "the labels no node carries were not counted: {c:#?}");
    assert_eq!(g.memory_report().range_indexes, 1, "an index is held for a label no node carries");
    // A second warm finds `:Real`'s current and builds nothing.
    let (_, trace) = engram_observe::with_trace(|| g.warm());
    assert_eq!(count(trace.counters(), STORE_BUILDS), 0, "{:#?}", trace.counters());
}

/// A SEEK OF A LABEL NO NODE CARRIES ANSWERS EMPTY AND BUILDS NOTHING, and
/// the first node to carry the label is found, its index built over the
/// label's members alone.
#[test]
fn a_seek_of_a_label_no_node_carries_answers_empty_and_its_first_node_is_found() {
    let g = corpus();
    let ((), trace) = engram_observe::with_trace(|| {
        assert_eq!(rows(&g, "MATCH (n:Ghost {k: 5}) RETURN count(n)"), vec![vec![Value::Int(0)]]);
        assert_eq!(rows(&g, "MATCH (n:Ghost) WHERE n.k = 5 AND n.j = 'x' RETURN count(n)"), vec![vec![Value::Int(0)]]);
        assert_eq!(
            g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("Ghost")).expect("a seek"),
            Some(Vec::new()),
            "a seek of a label no node carries: nothing can match"
        );
    });
    let c = trace.counters();
    assert_eq!(count(c, STORE_BUILDS), 0, "a seek of a label no node carries built an index: {c:#?}");

    // The label minted: its nodes are found, by a scan under the floor and
    // by its own index past it, and no partition-wide index is built.
    rows(&g, "CREATE (:Ghost {k: 5, j: 'x'})");
    assert_eq!(rows(&g, "MATCH (n:Ghost {k: 5}) RETURN n.j"), vec![vec![Value::Str("x".into())]]);
    rows(&g, "UNWIND range(6, 1000) AS i CREATE (:Ghost {k: i, j: 'x'})");
    let ((), trace) = engram_observe::with_trace(|| {
        let _ = g.warm();
        assert_eq!(rows(&g, "MATCH (n:Ghost {k: 5}) RETURN n.j"), vec![vec![Value::Str("x".into())]]);
        assert_eq!(rows(&g, "MATCH (n:Ghost {k: 777}) RETURN count(n)"), vec![vec![Value::Int(1)]]);
        assert_eq!(rows(&g, "MATCH (n:Ghost {k: 2000}) RETURN count(n)"), vec![vec![Value::Int(0)]]);
    });
    let c = trace.counters();
    assert!(count(c, SCOPED) >= 2, "`:Ghost`'s indexes were not built over its members once it had some: {c:#?}");
    assert_eq!(count(c, STORE_BUILDS), count(c, SCOPED), "a partition-wide index was built: {c:#?}");
}

/// A PROBE THAT NAMES NO LABEL STILL TAKES THE PARTITION'S INDEX: the
/// fallback went for a label never minted, and for nothing else.
#[test]
fn a_probe_that_names_no_label_still_builds_the_partitions_index() {
    let g = corpus();
    let (ids, trace) = engram_observe::with_trace(|| g.index_probe_eq_scoped("k", &Value::Int(5), None, None).expect("a seek"));
    let c = trace.counters();
    assert_eq!(ids.map(|ids| ids.len()), Some(2), "`:Real`'s and `:Other`'s node of that key");
    assert_eq!((count(c, STORE_BUILDS), count(c, SCOPED)), (1, 0), "the partition's index was not built: {c:#?}");
}
