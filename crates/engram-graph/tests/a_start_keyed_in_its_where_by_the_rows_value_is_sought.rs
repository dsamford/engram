//! A start keyed in its clause's WHERE by a value the row gives is sought,
//! as the same key in its map is (ledger L-2329).
//!
//! An application writes `NOT EXISTS { MATCH (lt:Heather) WHERE lt.id
//! = m.cinderMist }`; each row walked the label,
//! with a uniqueness constraint over the key or a declared index on it.
//!
//! Held here: a NOT EXISTS and an EXISTS over a constraint's key, a declared
//! key beside a range on another, and a MATCH, each answering as the same key
//! in the map and as with the property seek off, sought and walking a few
//! members; and what a writing transaction records (the security session's
//! reading): with precision locking on, a turn made meanwhile that the
//! WHERE names refuses its commit, one it does not name does not, with the
//! seek on as with it off.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MARKERS: &str = "interp.materialising start sought a uniqueness constraint's markers by its WHERE";
const DECLARED: &str = "interp.materialising start sought by its WHERE's list on a declared key";
const WALKED: &str = "graph.label member ids walked";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 3,000 turns over 60 conversations, a constraint on their id and an index
/// on their conversation; 300 messages, two in three naming a turn that is
/// there.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(&g, "CREATE CONSTRAINT turn_id FOR (t:Turn) REQUIRE t.id IS UNIQUE");
    counted(&g, "CREATE INDEX turn_conversation FOR (t:Turn) ON (t.chestnutBloom)");
    counted(&g, "UNWIND range(0, 2999) AS i CREATE (:Turn {id: 't-' + toString(i), chestnutBloom: 'c-' + toString(i % 60), seq: i / 60})");
    counted(
        &g,
        "UNWIND range(0, 299) AS i CREATE (:Msg {k: i, cinderMist: CASE WHEN i % 3 = 0 THEN 'gone-' + toString(i) ELSE 't-' + toString(i * 7) END, chestnutBloom: 'c-' + toString(i % 60), seq: i % 40})",
    );
    g
}

#[test]
fn a_where_key_the_row_gives_is_sought() {
    let g = estate();
    for (src, by_map, path) in [
        (
            "MATCH (m:Msg) WHERE m.k >= 0 AND NOT EXISTS { MATCH (lt:Turn) WHERE lt.id = m.cinderMist } RETURN collect(m.k) AS ks",
            "MATCH (m:Msg) WHERE m.k >= 0 AND NOT EXISTS { MATCH (lt:Turn {id: m.cinderMist}) } RETURN collect(m.k) AS ks",
            MARKERS,
        ),
        // A conjunct over the turn alone beside the row's: the prefilter lane
        // keeps the turns passing it, under its memo's bound, and answers
        // (no path asserted); past the bound, the seek.
        (
            "MATCH (m:Msg) WHERE m.k >= 0 AND EXISTS { MATCH (lt:Turn) WHERE m.cinderMist = lt.id AND lt.seq >= 0 } RETURN count(m) AS n",
            "MATCH (m:Msg) WHERE m.k >= 0 AND EXISTS { MATCH (lt:Turn {id: m.cinderMist}) WHERE lt.seq >= 0 } RETURN count(m) AS n",
            "",
        ),
        (
            "MATCH (m:Msg) WHERE m.k < 120 AND NOT EXISTS { MATCH (later:Turn) WHERE later.chestnutBloom = m.chestnutBloom AND later.seq > m.seq } RETURN collect(m.k) AS ks",
            "MATCH (m:Msg) WHERE m.k < 120 AND NOT EXISTS { MATCH (later:Turn {chestnutBloom: m.chestnutBloom}) WHERE later.seq > m.seq } RETURN collect(m.k) AS ks",
            DECLARED,
        ),
    ] {
        let (got, c) = counted(&g, src);
        let (want, _) = counted(&g, by_map);
        assert_eq!(got, want, "{src}");
        g.set_property_seek(false);
        let (off, _) = counted(&g, src);
        g.set_property_seek(true);
        assert_eq!(got, off, "{src}: with the property seek off");
        if !path.is_empty() {
            assert!(count(&c, path) >= 1, "{src}: {c:#?}");
            assert!(count(&c, WALKED) < 300 * 3_000 / 4, "{src}: {} members walked", count(&c, WALKED));
        }
    }
}

/// WHAT A WRITING TRANSACTION RECORDS (the security session's reading): it
/// reads that a message's turn is not there, then writes; a turn made
/// meanwhile with that id refuses its commit, with the seek on as with it off
/// (the walk registers the row's equality too), and one with another id does
/// not refuse the sought arm's.
#[test]
fn a_turn_the_where_names_made_meanwhile_refuses_the_commit() {
    let writer = "MATCH (m:Msg {k: 3}) WHERE NOT EXISTS { MATCH (lt:Turn) WHERE lt.id = m.cinderMist } SET m.orphan = true RETURN count(m) AS n";
    let outcome = |seek: bool, other: &str| -> Result<(), GraphError> {
        let g = estate();
        g.set_precision_locking(true);
        g.set_property_seek(seek);
        let stmt = parse_any(writer).expect("parse");
        let txn: GraphTxn = g.open_txn();
        let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_stmt(&g, &stmt, BTreeMap::new())));
        assert_eq!(r.expect("the writer").rows, vec![vec![Value::Int(1)]], "message 3 names gone-3");
        let c: BTreeMap<String, u64> = c.into_iter().collect();
        if seek {
            assert!(count(&c, MARKERS) >= 1, "the WHERE's key was not sought in the transaction: {c:#?}");
        }
        counted(&g, other);
        g.commit_owned(txn)
    };
    let named = "CREATE (:Turn {id: 'gone-3', chestnutBloom: 'c-3', seq: 99})";
    let unnamed = "CREATE (:Turn {id: 'gone-6', chestnutBloom: 'c-6', seq: 99})";
    for seek in [true, false] {
        let got = outcome(seek, named);
        assert!(matches!(got, Err(GraphError::TxnConflict)), "seek {seek}: a turn the WHERE names did not refuse the commit: {got:?}");
    }
    let sought = outcome(true, unnamed);
    assert!(sought.is_ok(), "a turn the WHERE does not name refused the sought arm's commit: {sought:?}");
}
