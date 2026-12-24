//! A MERGE of a path between nodes its row has bound reads them by identity
//! (ledger L-2337).
//!
//! The demand the clauses after a MATCH raise on each variable decides what
//! the matcher reads of a hop end: its id, a few properties, or the whole
//! record. A MERGE fell to the walk's catch-all and demanded every variable
//! in full, so an application's exposure projection, `MATCH (a)-[:WINTERS_IN]->
//! (img)-[:BURROWS_IN]->(p)-[af:RIPPLES_TO]->(c:Cowslip) WITH a, c, collect(..) ..
//! MERGE (a)-[v:OVERLOOKS]->(c) SET v.. = ..`, read each of its CVE ends
//! whole (71,524 in a probe at 60,000 assets) for a MERGE that matches and
//! creates by id. And a MERGE that matches between two bound nodes reads its
//! start again, which it read whole once for each CVE: now for what the
//! MERGE's items and the clauses after it read of it.
//!
//! The oracle of each case is the same statement on a twin estate with an
//! empty `FOREACH` after its MERGE: a FOREACH is a clause the walk does not
//! see through, so every variable is demanded in full, by the MATCH and by
//! the MERGE's read of its start again, as before.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BARE: &str = "interp.matcher bound a hop end bare";
const IN_FULL: &str = "graph.nodes materialised in full";

/// Assets `k` in 0..20, each with a package; package `k` is affected by the
/// CVEs `(k + j) % 30` for `j` in 0..10: 200 asset and CVE pairs, every CVE
/// in some. Assets and CVEs carry 400 bytes each.
const PAIRS: u64 = 200;

fn estate_on(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

fn estate() -> Graph {
    let g = estate_on(&Store::new());
    fill(&g);
    g
}

fn fill(g: &Graph) {
    let blob = BTreeMap::from([("blob".to_string(), Value::Str("x".repeat(400)))]);
    for src in [
        "UNWIND range(0, 29) AS j CREATE (:C {cid: j, blob: $blob})",
        "MATCH (c:C) WITH collect(c) AS cs UNWIND range(0, 19) AS k \
         CREATE (a:A {k: k, org: 'o' + toString(k % 3), blob: $blob})-[:R]->(p:P {id: 'p' + toString(k)}) \
         WITH k, p, cs UNWIND range(0, 9) AS j WITH k, p, j, cs[(k + j) % 30] AS c \
         CREATE (p)-[:S {sev: (k + j) % 4}]->(c)",
    ] {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        run_query(g, &q, blob.clone()).unwrap_or_else(|e| panic!("the estate: {e:?}"));
    }
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    traced(g, src).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` with an empty FOREACH after its MERGE (before its RETURN, if it has
/// one): every variable demanded in full, by the clauses before the MERGE and
/// from the MERGE on, as a MERGE demanded them before.
fn whole(src: &str) -> String {
    assert!(src.contains(" MERGE "), "a MERGE");
    match src.rfind(" RETURN ") {
        Some(at) => format!("{} FOREACH (x IN [] | SET c.zz = 1){}", &src[..at], &src[at..]),
        None => format!("{src} FOREACH (x IN [] | SET c.zz = 1)"),
    }
}

/// An answer, the statement's counters and the oracle's.
type AgainstTheOracle = (Vec<Vec<Value>>, BTreeMap<String, u64>, BTreeMap<String, u64>);

/// What the MERGEs left: every VULNERABLE edge with its properties.
const LEFT: &str = "MATCH (a:A)-[v:V]->(c:C) \
                    RETURN a.k, c.cid, v.ps, v.sev, v.org, v.created, v.matched ORDER BY a.k, c.cid";

/// The statement on a fresh estate and its oracle on a twin: the answers and
/// what each left must be the same. The statement's counters, and the
/// oracle's.
fn against_the_oracle(src: &str) -> AgainstTheOracle {
    let (g, oracle) = (estate(), estate());
    let (got, c) = traced(&g, src);
    let (want, oc) = traced(&oracle, &whole(src));
    assert_eq!(got, want, "the answer of {src}");
    assert_eq!(rows(&g, LEFT), rows(&oracle, LEFT), "what {src} left");
    (got, c, oc)
}

/// THE PROJECTION'S SHAPE, as it runs after its first run: each CVE end is
/// bound by its id, not read whole, and the MERGE, which matches every edge
/// now, reads its start again for `org`, not whole; the same 200 edges hold
/// the same properties. (The first run creates every edge, and the create
/// reads both ends whole, as it did: measured on the run that matches.)
#[test]
fn a_merge_reads_the_end_it_matches_by_identity() {
    const SRC: &str = "MATCH (a:A)-[:R]->(p:P)-[s:S]->(c:C) \
         WITH a, c, collect(p.id) AS ps, max(s.sev) AS sev \
         MERGE (a)-[v:V]->(c) SET v.ps = ps, v.sev = sev, v.org = a.org RETURN count(v) AS n";
    let (g, oracle) = (estate(), estate());
    assert_eq!(traced(&g, SRC).0, traced(&oracle, &whole(SRC)).0, "the first run, which creates");
    let (got, c) = traced(&g, SRC);
    let (want, oc) = traced(&oracle, &whole(SRC));
    assert_eq!(got, want, "the run that matches");
    assert_eq!(rows(&g, LEFT), rows(&oracle, LEFT), "what the runs left");
    assert_eq!(got, [vec![Value::Int(PAIRS as i64)]]);
    assert_eq!(
        count(&c, "interp.merge matched a relationship between two bound nodes from their adjacency"),
        PAIRS,
        "the premise: every MERGE matched: {c:#?}"
    );
    assert!(count(&c, BARE) >= PAIRS, "every CVE end bound bare: {c:#?}");
    // The oracle read each CVE end whole, and the MERGE its start again,
    // whole, for each.
    assert!(count(&oc, IN_FULL) >= 2 * PAIRS, "the oracle's full reads: {oc:#?}");
    assert!(
        count(&c, IN_FULL) + 2 * PAIRS <= count(&oc, IN_FULL),
        "{} full reads against the oracle's {}: {c:#?}",
        count(&c, IN_FULL),
        count(&oc, IN_FULL)
    );
}

/// A MERGE that creates, then the same MERGE that matches: ON CREATE and ON
/// MATCH read the bound nodes' properties, which the demand carries.
#[test]
fn on_create_and_on_match_read_what_they_name() {
    const SRC: &str = "MATCH (a:A)-[:R]->(p:P)-[s:S]->(c:C) WHERE a.k < 5 \
         WITH a, c, collect(p.id) AS ps \
         MERGE (a)-[v:V]->(c) ON CREATE SET v.created = a.org ON MATCH SET v.matched = c.cid \
         SET v.ps = ps RETURN a.k AS k, c.cid AS cid ORDER BY k, cid LIMIT 7";
    let (g, oracle) = (estate(), estate());
    for round in ["creates", "matches"] {
        let (got, _) = traced(&g, SRC);
        let (want, _) = traced(&oracle, &whole(SRC));
        assert_eq!(got, want, "the MERGE that {round}");
        assert_eq!(got.len(), 7, "the MERGE that {round}");
        assert_eq!(rows(&g, LEFT), rows(&oracle, LEFT), "what the MERGE that {round} left");
    }
    let edges = rows(&g, "MATCH (:A)-[v:V]->(:C) RETURN count(v), count(v.created), count(v.matched)");
    assert_eq!(edges, [vec![Value::Int(50), Value::Int(50), Value::Int(50)]], "created once, matched once");
}

/// A node the clauses after the MERGE return is still read whole.
#[test]
fn a_node_returned_after_the_merge_is_read_whole() {
    let (got, _, _) = against_the_oracle(
        "MATCH (a:A {k: 2})-[:R]->(p:P)-[s:S]->(c:C) WITH a, c \
         MERGE (a)-[v:V]->(c) RETURN c ORDER BY c.cid",
    );
    assert_eq!(got.len(), 10);
    for row in &got {
        let Value::Node { labels, props, .. } = &row[0] else { panic!("a node: {:?}", row[0]) };
        assert_eq!(labels, &["C".to_string()]);
        assert!(props.contains_key("blob") && props.contains_key("cid"), "RETURN c reads the node whole: {props:?}");
    }
}

/// Run `src` inside `txn` on `g`, leaving the transaction open.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

/// In a transaction that has written already, ends are read from the store
/// (its buffered versions must win), and the MERGE is the oracle's.
#[test]
fn a_transaction_that_has_written_merges_as_the_oracle_does() {
    const SRC: &str = "MATCH (a:A)-[:R]->(p:P)-[s:S]->(c:C) WITH a, c, max(s.sev) AS sev \
                       MERGE (a)-[v:V]->(c) SET v.sev = sev, v.org = a.org";
    let (g, oracle) = (estate(), estate());
    for (graph, src) in [(&g, SRC.to_string()), (&oracle, whole(SRC))] {
        let txn = run_in(graph, graph.open_txn(), "MATCH (c:C {cid: 3}) SET c.blob = 'y'");
        let txn = run_in(graph, txn, &src);
        graph.commit_owned(txn).expect("commits");
    }
    assert_eq!(rows(&g, LEFT), rows(&oracle, LEFT));
    assert_eq!(rows(&g, "MATCH (:A)-[v:V]->(:C) RETURN count(v)"), [vec![Value::Int(PAIRS as i64)]]);
}

/// T1 runs `statement` and stays open; T2 commits `meanwhile`; whether T1
/// then commits. One store, two graphs; precision locking is `precise`.
fn staged(precise: bool, statement: &str, meanwhile: &str) -> bool {
    let store = Store::new();
    let (t1, t2) = (estate_on(&store), estate_on(&store));
    fill(&t1);
    t1.set_precision_locking(precise);
    t2.set_precision_locking(precise);
    let txn = run_in(&t1, t1.open_txn(), statement);
    let other = run_in(&t2, t2.open_txn(), meanwhile);
    t2.commit_owned(other).expect("T2 commits");
    t1.commit_owned(txn).is_ok()
}

/// THE READ SET: a CVE end bound by its id is recorded as read, as the whole
/// record was, so a write to it meanwhile refuses the MERGE's commit, with
/// and without precision locking, as it refuses the oracle's.
#[test]
fn a_write_to_an_end_the_merge_read_refuses_its_commit() {
    const SRC: &str = "MATCH (a:A)-[:R]->(p:P)-[s:S]->(c:C) WITH a, c MERGE (a)-[v:V]->(c)";
    const MEANWHILE: &str = "MATCH (c:C {cid: 5}) SET c.x = 1";
    assert!(!staged(false, SRC, MEANWHILE), "a write to a CVE the MERGE read did not refuse its commit");
    for precise in [false, true] {
        assert_eq!(
            staged(precise, SRC, MEANWHILE),
            staged(precise, &whole(SRC), MEANWHILE),
            "precision locking {precise}: the commit's fate is the oracle's"
        );
    }
}
