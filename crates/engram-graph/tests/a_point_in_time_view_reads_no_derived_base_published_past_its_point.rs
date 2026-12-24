#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A point-in-time view answers as the graph stood at its point, whatever
//! derived bases its graph holds from past it (ledger L-1801).
//!
//! A graph's adjacency tables and label memberships are published at a point
//! by a compaction (`compact_paged_emitting`) and, after a restart, adopted
//! from the derived sidecar beside the segments
//! (`Graph::adopt_derived_sidecar`), which is checked against the sealed set
//! and the store's newest rows but not against any view's point. Both publish
//! into the graph they are run for, and nowhere else:
//!
//! - a view at a point (`Graph::as_of`) — a bookmark from before a restart, a
//!   `BEGIN {engram.asOf}`, a pin — is a graph of its own over the store
//!   frozen at its point, and builds what it reads from the stored versions
//!   there;
//! - a transaction's view of its snapshot (`Graph::view_at_snapshot`) takes
//!   its graph's tables and memberships, whichever side of the snapshot they
//!   stand, and reads again, as they stood at the snapshot, the nodes their
//!   change logs name since the older of the two (L-1088).
//!
//! Held here: a view at a point before an adopted sidecar's, and a
//! transaction's view of a snapshot before a compaction's bases, each answer
//! the traversals and the membership the graph answered at that point.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-view-bases-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stmt(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

fn graph_on(store: &Store) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// 24 `:P` nodes, node 0 related to each other by `:R`, and some by `:S`.
fn build(g: &Graph, s: &Store) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
    }
    for i in 1..24i64 {
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    for i in 1..12i64 {
        stmt(g, &format!("MATCH (a:P {{id: {i}}}), (b:P {{id: {}}}) CREATE (a)-[:S]->(b)", (i + 5) % 24));
    }
    s.seal();
}

/// The graph's bases published: the membership of `:P` and the adjacency
/// tables either way, of every type and of `:R`.
fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// Moves past the point: eight more `:P` nodes, each related to node 0.
fn moves(g: &Graph) {
    for i in 24..32i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
}

/// What a reader at a point answers: every out- and in-neighbourhood, of
/// every type and of `:R`, and the membership of `:P`.
type Answers = (Vec<(u64, Vec<u64>, Vec<u64>, Vec<u64>)>, usize);

fn answers(g: &Graph) -> Answers {
    let r = g.type_tokens_peek(&["R".to_string()]);
    let peers = |i: u64, d: Dir, t: &Option<Vec<u32>>| {
        let mut v: Vec<u64> = g.adjacent_slim(i, d, t).iter().map(|e| e.peer).collect();
        v.sort_unstable();
        v
    };
    let hoods = (0..40u64)
        .map(|i| (i, peers(i, Dir::Out, &None), peers(i, Dir::In, &None), peers(i, Dir::Out, &r)))
        .filter(|(_, out, inn, _)| !out.is_empty() || !inn.is_empty())
        .collect();
    (hoods, g.members_ids(Some("P")).expect("members P").len())
}

fn counter(t: &engram_observe::Trace, name: &str) -> u64 {
    t.counters().get(name).copied().unwrap_or(0)
}

/// After a restart, the graph adopts its derived sidecar, stamped past a
/// bookmark from before it; a view at the bookmark answers as the graph stood
/// there, and the graph as it stands now.
#[test]
fn a_view_at_a_point_before_an_adopted_derived_sidecar_answers_as_the_graph_stood_there() {
    let dir = TmpDir::new("restart");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    let before = g.commit_point();
    let at_before = answers(&g);
    // A reader pinned at the point keeps every version a view there reads
    // from the compaction below.
    let pin = store.pin_snapshot();
    moves(&g);
    let now = answers(&g);
    assert_ne!(now, at_before, "the fixture: the moves moved nothing the answers read");
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");

    // The restart: a fresh graph over the same segments, every derived
    // structure in memory gone, adopts the bases from the sidecar.
    let reopened = graph_on(&store);
    let adopted = reopened.adopt_derived_sidecar(dir.path());
    assert!(adopted > 0, "the premise: the sidecar was adopted");
    let view = reopened.as_of(before).expect("a view at the bookmark");
    let (got, t) = engram_observe::with_trace(|| answers(&view));
    assert_eq!(got, at_before, "a view at a point before the adopted sidecar answered otherwise than the graph stood there");
    assert_eq!(
        counter(&t, "graph.adjacency tables adopted from disk") + counter(&t, "graph.membership snapshots adopted from disk"),
        0,
        "a view adopted a base from the sidecar"
    );
    // The control: the graph that adopted the bases answers as it stands now.
    assert_eq!(answers(&reopened), now, "the reopened graph did not answer as the graph stands now");
    drop(pin);
}

/// A compaction publishes its bases into the graph, stamped past an open
/// transaction's snapshot; the transaction's view takes them from the graph,
/// carried back to its snapshot, and answers as the graph stood there.
#[test]
fn a_transactions_view_over_bases_a_compaction_published_past_its_snapshot_answers_at_its_snapshot() {
    let dir = TmpDir::new("txn");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    let at_snapshot = answers(&g);
    let (txn, at) = g.open_txn_at();
    // Moves the graph's bases have not caught up with: the compaction's
    // publish, stamped past them, wins every slot.
    moves(&g);
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    let (compacted, t) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache)
    });
    compacted.expect("compaction");
    assert!(
        counter(&t, "graph.membership snapshots published by compaction") > 0
            && counter(&t, "graph.adjacency tables published by compaction") > 0,
        "the premise: the compaction published bases past the snapshot: {:?}",
        t.counters()
    );
    assert_ne!(answers(&g), at_snapshot, "the fixture: the moves moved nothing the answers read");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, t) = engram_observe::with_trace(|| answers(&view));
    assert_eq!(
        got, at_snapshot,
        "a transaction's view over bases a compaction published past its snapshot answered otherwise than the graph \
         stood there"
    );
    assert!(
        counter(&t, "graph.a view of a transaction's snapshot took a membership from its graph") > 0,
        "the premise: the view took its graph's membership: {:?}",
        t.counters()
    );
    assert_eq!(
        counter(&t, "graph.a view of a transaction's snapshot built a structure from the stored versions"),
        0,
        "the premise: the view built a structure of its own rather than take its graph's: {:?}",
        t.counters()
    );
    drop((view, hold));
    g.rollback_owned(txn);
}
