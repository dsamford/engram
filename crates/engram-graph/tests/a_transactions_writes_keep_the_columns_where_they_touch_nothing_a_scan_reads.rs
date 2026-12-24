//! A TRANSACTION'S WRITES DECLINE A CLAUSE'S SCAN ONLY WHERE THEY TOUCH WHAT
//! IT READS (ledger L-2519).
//!
//! The one scan a writing clause keeps of its start's label reads the
//! label's columns, which hold committed state. A statement in a
//! transaction that has written sees its own writes, so the columns answer
//! for it only where those writes touched nothing the scan reads: the
//! label's membership, and a property the WHERE reads on a node that holds
//! the label before or after the write. Asked here of
//! `Graph::columns_usable_for_test` after one write each, and of the
//! statement itself: it keeps its scan exactly where the gate says the
//! columns are usable, and answers as the same statement with the columns
//! off does.
//!
//! Touched: a node of another label given `Far`; `Far` removed from a node;
//! a read property set or removed on a `Far`; one set on a node whose
//! labels held `Far` before the statement removed it; a `Far` created; a
//! `Far` detached and deleted. Untouched: a node of another label created; a
//! relationship made to a `Far`, one deleted, one's property set; a
//! property of a `Far` the scan does not read; a read property of a node of
//! another label; a node of another label detached from a `Far` and
//! deleted. A name with no token is touched by nothing, and a name the
//! transaction wrote has a token.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const KEPT_PAST_WRITES: &str =
    "interp.materialising clause kept one scan of its start's label past its transaction's writes: they touched none of what it reads";

/// The joined statement: ten driving rows, each `Mid`'s key looked up among
/// a hundred `Far`s, which it reads `key` and `state` of.
const JOINED: &str = "MATCH (s:Src)-[:LINK]->(m:Mid) MATCH (f:Far) WHERE f.key = m.key AND f.state IN ['s1', 's2'] \
                      SET f.seen = 1 RETURN s.id AS s, f.id AS f ORDER BY s, f";

const READS: [&str; 2] = ["key", "state"];

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src).0.rows
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// A hundred `Far`s, their keys `k0` to `k9` and their states `s1` to `s3`;
/// ten `Aside`s with a key and state as a `Far`'s; ten `Src`s each linked to
/// one `Mid` whose key is `k0` to `k9`; and one `NOTE` from `Far` 4 to
/// `Aside` 4. With the columns on, or off as `Graph::set_columnar_scans`
/// turns them off.
fn graph(columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 99) AS i CREATE (:Far {id: i, key: 'k' + toString(i % 10), state: ['s1', 's2', 's3'][i % 3]})",
        "UNWIND range(0, 9) AS i CREATE (:Aside {id: i, key: 'k' + toString(i), state: 's1'})",
        "UNWIND range(0, 9) AS i CREATE (:Src {id: i})-[:LINK]->(:Mid {id: i, key: 'k' + toString(i)})",
        "MATCH (f:Far {id: 4}), (a:Aside {id: 4}) CREATE (f)-[:NOTE {w: 1}]->(a)",
    ] {
        run(&g, q);
    }
    g.set_columnar_scans(columnar);
    g
}

/// The writes that touch what the scan reads.
const TOUCHED: &[(&str, &str)] = &[
    ("a node of another label given Far", "MATCH (a:Aside {id: 1}) SET a:Far"),
    ("Far removed from a node", "MATCH (f:Far {id: 1}) REMOVE f:Far"),
    ("a read property set on a Far", "MATCH (f:Far {id: 1}) SET f.key = 'k2'"),
    ("a read property removed from a Far", "MATCH (f:Far {id: 2}) REMOVE f.state"),
    ("a read property set on a node whose labels held Far", "MATCH (f:Far {id: 1}) REMOVE f:Far SET f.key = 'k2'"),
    ("a Far created", "CREATE (:Far {id: 500, key: 'k1', state: 's1'})"),
    ("a Far detached and deleted", "MATCH (f:Far {id: 3}) DETACH DELETE f"),
];

/// The writes that touch nothing the scan reads.
const UNTOUCHED: &[(&str, &str)] = &[
    ("a node of another label created", "CREATE (:Aside {id: 50, key: 'k1', state: 's1'})"),
    ("a relationship made to a Far", "MATCH (f:Far {id: 1}), (a:Aside {id: 1}) CREATE (f)-[:NOTE]->(a)"),
    ("a relationship of a Far deleted", "MATCH (:Far {id: 4})-[n:NOTE]->() DELETE n"),
    ("a relationship of a Far given a property", "MATCH (:Far {id: 4})-[n:NOTE]->() SET n.w = 2"),
    ("a property of a Far the scan does not read", "MATCH (f:Far {id: 1}) SET f.note = 'x'"),
    ("a read property of a node of another label", "MATCH (a:Aside {id: 1}) SET a.key = 'k2'"),
    ("a node of another label detached from a Far and deleted", "MATCH (a:Aside {id: 4}) DETACH DELETE a"),
];

/// Whether the columns answer for a scan of `labels` reading `props` after
/// `earlier`, in the transaction that wrote it.
fn usable_after(g: &Graph, earlier: &str, labels: &[&str], props: &[&str]) -> bool {
    g.begin_txn().expect("begin");
    run(g, earlier);
    let usable = g.columns_usable_for_test(labels, props);
    g.rollback_txn();
    usable
}

/// The joined statement after `earlier`, in one transaction: its rows and
/// what it counted.
fn joined_after(g: &Graph, earlier: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    g.begin_txn().expect("begin");
    run(g, earlier);
    let (r, c) = counted(g, JOINED);
    g.rollback_txn();
    (r.rows, c)
}

/// THE GATE: the columns answer where nothing was written, and after each
/// untouched write; not after a touched one, nor with the columns off.
#[test]
fn the_columns_answer_after_a_write_that_touches_nothing_the_scan_reads() {
    let g = graph(true);
    assert!(g.columns_usable_for_test(&["Far"], &READS), "outside a transaction");
    g.begin_txn().expect("begin");
    run(&g, "MATCH (f:Far {id: 1}) RETURN f.key");
    assert!(g.columns_usable_for_test(&["Far"], &READS), "in a transaction that has only read");
    g.rollback_txn();
    for (what, earlier) in TOUCHED {
        assert!(!usable_after(&g, earlier, &["Far"], &READS), "{what}: the columns answered");
    }
    for (what, earlier) in UNTOUCHED {
        assert!(usable_after(&g, earlier, &["Far"], &READS), "{what}: the columns declined");
    }
    let off = graph(false);
    assert!(!off.columns_usable_for_test(&["Far"], &READS), "the columns off answered");
}

/// A NAME WITH NO TOKEN IS TOUCHED BY NOTHING: no row carries it, committed
/// or buffered, since a name a transaction writes is minted as it is
/// written. A label and a property the transaction wrote first are touched.
#[test]
fn a_name_with_no_token_is_untouched_and_one_the_transaction_wrote_is_not() {
    let g = graph(true);
    let set_key = "MATCH (f:Far {id: 1}) SET f.key = 'k2'";
    assert!(usable_after(&g, set_key, &["Nameless"], &["key"]), "a label with no token");
    assert!(usable_after(&g, set_key, &["Far"], &["neverWritten"]), "a property with no token");
    assert!(!usable_after(&g, "CREATE (:Fresh {x: 1})", &["Fresh"], &["x"]), "a label the transaction minted");
    assert!(!usable_after(&g, "MATCH (f:Far {id: 1}) SET f.fresh = 1", &["Far"], &["fresh"]), "a property it minted");
}

/// A SCAN OF EVERY NODE is touched by any change of membership, and by a
/// read property's change on any node; not by a relationship, nor by a
/// property it does not read.
#[test]
fn a_scan_of_every_node_is_touched_by_any_membership_change() {
    let g = graph(true);
    for (what, earlier, usable) in [
        ("a relationship made", "MATCH (f:Far {id: 1}), (a:Aside {id: 1}) CREATE (f)-[:NOTE]->(a)", true),
        ("a property not read", "MATCH (f:Far {id: 1}) SET f.note = 'x'", true),
        ("a node created", "CREATE (:Aside {id: 50})", false),
        ("a label added", "MATCH (m:Mid {id: 1}) SET m:Tagged", false),
        ("a read property on a node of any label", "MATCH (m:Mid {id: 1}) SET m.key = 'k5'", false),
    ] {
        assert_eq!(usable_after(&g, earlier, &[], &["key"]), usable, "{what}");
    }
}

/// THE STATEMENT KEEPS ITS SCAN EXACTLY WHERE THE GATE OPENS, and answers as
/// it does with the columns off, after every write above.
#[test]
fn the_statement_keeps_its_scan_where_the_gate_opens_and_answers_as_the_walk() {
    let (subject, oracle) = (graph(true), graph(false));
    let (r, c) = counted(&subject, JOINED);
    assert_eq!(count(&c, KEPT), 1, "the premise: outside a transaction the scan is kept: {c:#?}");
    assert!(!r.rows.is_empty(), "the premise: the join finds rows");
    assert_eq!(r.rows, run(&oracle, JOINED), "the premise: outside a transaction the two answer alike");
    for (what, earlier, usable) in TOUCHED.iter().map(|(w, e)| (w, e, false)).chain(UNTOUCHED.iter().map(|(w, e)| (w, e, true))) {
        let (rows, c) = joined_after(&subject, earlier);
        let (orows, oc) = joined_after(&oracle, earlier);
        assert_eq!(count(&c, KEPT), u64::from(usable), "{what}: {c:#?}");
        assert_eq!(count(&c, KEPT_PAST_WRITES), u64::from(usable), "{what}: {c:#?}");
        assert_eq!(count(&oc, KEPT), 0, "{what}: the premise, no scan with the columns off: {oc:#?}");
        assert_eq!(rows, orows, "{what}");
    }
}
