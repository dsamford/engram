//! A writing clause keeps one scan of a label it walks across its driving
//! rows, indexed by its WHERE's equalities (ledger L-2252).
//!
//! `UNWIND $assetIds AS aid MATCH (a:Garnet {id: aid}) … MATCH
//! (a)-[:OVERLOOKS]->(cve:Cowslip) MATCH (f:Cairn) WHERE f.cve = cve.chestnutTide
//! AND f.status IN […] MERGE (a)<-[l:ADJOINS {source: …}]-(f) SET …`
//! joins every (asset, CVE) row to the findings of its CVE, with no index
//! declared on `Finding.cve`. The matcher walked the label for each row:
//! 92,827 findings read once a row on a loaded server, 1,800 s to the watchdog, and
//! the follower's breaker open behind it.
//!
//! The oracle of every case is the same statement on a graph whose lever is
//! off (`Graph::set_writer_clause_scan(false)`, the server's
//! `--no-writer-clause-scan`): each driving row then tests the label from
//! its columns by itself (ledger L-2232, step 2), which answers the same
//! rows in the same order and records the same keys.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, GraphTxn, QueryResult, RunError, run_query,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const KEPT: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const LOOKED_UP: &str = "interp.materialising start candidates were looked up in their clause's scan";
const TESTED: &str = "interp.materialising start candidates were tested from their label's columns";
const PROJECTED: &str = "graph.projected node materialisations";
const IN_FULL: &str = "graph.nodes materialised in full";

fn try_counted(g: &Graph, src: &str) -> (Result<QueryResult, RunError>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()))
}

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let (r, c) = try_counted(g, src);
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn run(g: &Graph, src: &str) -> QueryResult {
    counted(g, src).0
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Forty assets, each vulnerable to three of thirty CVEs, and three hundred
/// findings: a `cve` that names one of forty-five ids (a third of them no
/// CVE has) or none at all, a status of three, and a `code` that is an
/// integer on the even findings and the same number as a float on the odd.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(1, 40) AS i CREATE (:Foxglove {id: 'a' + toString(i), n: i})",
        "UNWIND range(1, 30) AS i CREATE (:Cowslip {chestnutTide: 'c' + toString(i), n: i})",
        "MATCH (a:Foxglove) UNWIND [0, 1, 2] AS d MATCH (c:Cowslip {n: ((a.n + d * 7) % 30) + 1}) CREATE (a)-[:OVERLOOKS]->(c)",
        "UNWIND range(1, 300) AS i CREATE (:Cairn {fid: i, cve: CASE WHEN i % 11 = 0 THEN null ELSE 'c' + toString(i % 45) \
         END, status: ['open', 'triaged', 'closed'][i % 3], code: CASE WHEN i % 2 = 0 THEN i % 10 ELSE toFloat(i % 10) END})",
    ] {
        run(&g, q);
    }
    g
}

/// The estate with the lever off: every driving row tests the label from its
/// columns by itself.
fn walked() -> Graph {
    let g = estate();
    g.set_writer_clause_scan(false);
    g
}

/// Every node and relationship of `g`, as text.
fn everything(g: &Graph) -> String {
    let nodes = run(g, "MATCH (n) RETURN labels(n)[0] AS l, coalesce(n.id, n.chestnutTide, toString(n.fid)) AS k, properties(n) AS n ORDER BY l, k");
    let rels = run(
        g,
        "MATCH (a)-[r]->(b) RETURN type(r) AS t, coalesce(a.id, a.chestnutTide, toString(a.fid)) AS a, coalesce(b.id, b.chestnutTide, \
         toString(b.fid)) AS b, properties(r) AS r ORDER BY t, a, b",
    );
    format!("{:?}\n{:?}", nodes.rows, rels.rows)
}

const JOIN: &str = "UNWIND ['a1', 'a2', 'a3', 'a4', 'a5', 'a6'] AS aid MATCH (a:Foxglove {id: aid}) MATCH (a)-[:OVERLOOKS]->(cve:Cowslip) \
                    MATCH (f:Cairn) WHERE f.cve = cve.chestnutTide AND f.status IN ['open', 'triaged'] MERGE (a)<-[l:ADJOINS \
                    {source: 'sbom'}]-(f) SET l.confidence = 0.5 RETURN a.id AS a, cve.chestnutTide AS c, f.fid AS f ORDER BY a, c, f";

/// An application's join in small: eighteen (asset, CVE) rows, one scan of the
/// findings, and each row a lookup. With the lever off each row tests all
/// three hundred findings from their columns. Both answer the same rows, in
/// the same order, and leave the same graph.
#[test]
fn the_finding_join_scans_its_label_once() {
    let subject = estate();
    let (r, c) = counted(&subject, JOIN);
    assert_eq!(count(&c, KEPT), 1, "{c:#?}");
    assert_eq!(count(&c, LOOKED_UP), 18, "six assets of three CVEs each: {c:#?}");
    assert_eq!(count(&c, TESTED), 0, "no row was tested by itself: {c:#?}");
    let read = count(&c, PROJECTED) + count(&c, IN_FULL);

    let oracle = walked();
    let (or, oc) = counted(&oracle, JOIN);
    assert_eq!(count(&oc, KEPT), 0, "the premise: with the lever off no scan is kept: {oc:#?}");
    assert_eq!(count(&oc, TESTED), 18, "and each row tests the label by itself: {oc:#?}");
    assert_eq!(read, count(&oc, PROJECTED) + count(&oc, IN_FULL), "the same nodes are read either way");
    assert!(r.rows.len() > 18, "the join finds findings: {}", r.rows.len());
    assert_eq!(r.rows, or.rows);
    assert_eq!(everything(&subject), everything(&oracle));
}

/// Every value is joined as `=` joins it: an integer with the float it
/// equals and the reverse, a string with no number, a null and a NaN with
/// nothing, a property some members lack, the same value twice (its rows
/// twice), two equalities as one key, the equality written the other way
/// round, an OPTIONAL MATCH nothing answers, and a side that raises for one
/// row (the same error). And A CONJUNCT THAT READS THE ROW BESIDE THE
/// EQUALITY, `f.fid > v.min` with a threshold that differs by row: it is
/// true of a member for one row and false for the next, so it is no part of
/// what is tested when the scan is built. Each case: the statement, and
/// whether the clause must keep a scan.
#[test]
fn every_value_is_joined_as_equality_joins_it() {
    let cases: &[(&str, Option<bool>)] = &[
        ("UNWIND [1, 1.0, 2, 7.0, 99] AS v MATCH (f:Cairn) WHERE f.code = v SET f.hit = v RETURN v, count(f) AS n ORDER BY n, toString(v)", Some(true)),
        ("UNWIND ['c5', 5, 5.0, true] AS v MATCH (f:Cairn) WHERE f.cve = v SET f.hit = 1 RETURN toString(v) AS v, count(f) AS n ORDER BY v", Some(true)),
        ("UNWIND [null, 0.0 / 0.0, 3] AS v MATCH (f:Cairn) WHERE f.code = v SET f.hit = 1 RETURN count(f) AS n", Some(true)),
        ("UNWIND ['c1', 'c1', 'c2'] AS v MATCH (f:Cairn) WHERE f.cve = v SET f.seen = coalesce(f.seen, 0) + 1 RETURN v, f.fid AS f ORDER BY v, f", Some(true)),
        (
            "UNWIND [[1, 'open'], [2, 'closed'], [3.0, 'triaged']] AS p MATCH (f:Cairn) WHERE f.code = p[0] AND f.status = p[1] SET \
             f.pair = 1 RETURN p[1] AS s, count(f) AS n ORDER BY s",
            Some(true),
        ),
        ("UNWIND ['c3', 'c44'] AS v MATCH (f:Cairn) WHERE v = f.cve SET f.rev = 1 RETURN v, count(f) AS n ORDER BY v", Some(true)),
        (
            "UNWIND [{c: 'c3', min: 100}, {c: 'c4', min: 250}] AS v MATCH (f:Cairn) WHERE f.cve = v.c AND f.fid > v.min SET f.late = 1 \
             RETURN v.c AS c, f.fid AS f ORDER BY c, f",
            Some(true),
        ),
        ("UNWIND ['c1', 'zzz'] AS v OPTIONAL MATCH (f:Cairn) WHERE f.cve = v SET f.o = 1 RETURN v, count(f) AS n ORDER BY v", Some(true)),
        ("UNWIND [1, 0] AS d MATCH (f:Cairn) WHERE f.code = 10 / d SET f.e = 1 RETURN count(f) AS n", None),
        ("UNWIND range(1, 300) AS i MATCH (f:Cairn) WHERE f.code = i % 10 AND f.status <> 'closed' SET f.touched = i RETURN count(*) AS n", Some(true)),
    ];
    for (statement, kept) in cases {
        let (subject, oracle) = (estate(), walked());
        let (r, c) = try_counted(&subject, statement);
        let (or, oc) = try_counted(&oracle, statement);
        assert_eq!(count(&oc, KEPT), 0, "the premise: the oracle keeps no scan: {statement}");
        if let Some(kept) = kept {
            assert_eq!(count(&c, KEPT) == 1, *kept, "{statement}: {c:#?}");
        }
        match (r, or) {
            (Ok(r), Ok(or)) => {
                assert_eq!(r.columns, or.columns, "{statement}");
                assert_eq!(format!("{:?}", r.rows), format!("{:?}", or.rows), "{statement}");
            }
            (Err(e), Err(oe)) => assert_eq!(e.to_string(), oe.to_string(), "{statement}"),
            (r, or) => panic!("{statement}: one answered and one refused: {r:?} against {or:?}"),
        }
        assert_eq!(everything(&subject), everything(&oracle), "{statement}");
    }
    // The cases answer something: an integer joins the float it equals.
    let g = estate();
    let both = run(&g, "UNWIND [1] AS v MATCH (f:Cairn) WHERE f.code = v SET f.hit = 1 RETURN count(f)");
    assert_eq!(both.rows, [vec![Value::Int(30)]], "the thirty findings whose code is 1 or 1.0");
}

/// A statement run in a transaction that is handed back uncommitted.
fn buffered(g: &Graph, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("txn {src}: {e:?}"));
    txn
}

/// WHAT IT RECORDS. Every member of the label, once a clause: the read set
/// is the lever-off run's, which notes every member at every row, and the
/// walk's (both levers off), which reads every member at every row. A
/// member in no row's bucket, rewritten by another transaction so that it
/// joins, aborts the statement's on all three; a node of another label does
/// not.
#[test]
fn every_member_is_recorded_once_a_clause() {
    let statement = "UNWIND ['c1', 'c2', 'c3'] AS v MATCH (f:Cairn) WHERE f.cve = v SET f.hit = 1";
    let read_set = |g: &Graph| {
        g.begin_txn().expect("begin");
        let (_, c) = counted(g, statement);
        let n = g.read_set_len_for_test();
        g.rollback_txn();
        (n, c)
    };
    let (kept, c) = read_set(&estate());
    let (walk, oc) = read_set(&walked());
    assert_eq!(count(&c, KEPT), 1, "{c:#?}");
    assert_eq!(count(&c, LOOKED_UP), 3, "{c:#?}");
    assert_eq!(count(&oc, KEPT), 0, "{oc:#?}");
    assert_eq!(kept, walk, "the read set is the lever-off run's");
    assert!(kept >= 300, "every finding is in it: {kept}");
    let neither = estate();
    neither.set_writer_column_filter(false);
    assert_eq!(kept, read_set(&neither).0, "and the walk's, with both levers off");

    let outcome = |g: Graph, other: &str| {
        let held = buffered(&g, statement);
        run(&g, other);
        g.commit_owned(held)
    };
    let into_a_bucket = "MATCH (f:Cairn {fid: 77}) SET f.cve = 'c1'";
    assert!(matches!(outcome(estate(), into_a_bucket), Err(GraphError::TxnConflict)), "a member in no bucket was not recorded");
    assert!(matches!(outcome(walked(), into_a_bucket), Err(GraphError::TxnConflict)), "the premise: nor by the walk");
    let apart = "MATCH (a:Foxglove {id: 'a9'}) SET a.note = 'x'";
    assert!(outcome(estate(), apart).is_ok(), "a node of another label aborted it");
}

/// WHERE NO SCAN IS KEPT, and the rows are tested one at a time or walked as
/// before: a start with a map; a start of two labels; an equality with a
/// constant alone (nothing of the row to join by); a label of a few
/// members; a clause of one driving row, as a CALL body's is at each of its
/// rows; a transaction whose writes touched the label (ledger L-2519); an
/// equality on an encrypted property. Each answers as the lever-off run
/// does. A transaction whose writes touched another label keeps its scan.
#[test]
fn a_clause_that_cannot_keep_a_scan_answers_as_before() {
    for (statement, tested_by_row) in [
        ("UNWIND ['c1', 'c2'] AS v MATCH (f:Cairn {status: 'open'}) WHERE f.cve = v SET f.m = 1 RETURN v, count(f) AS n ORDER BY v", true),
        ("UNWIND ['c1', 'c2'] AS v MATCH (f:Cairn) WHERE f.cve = 'c1' AND v <> 'zz' SET f.k = 1 RETURN v, count(f) AS n ORDER BY v", true),
        ("UNWIND ['c1', 'c2'] AS v MATCH (c:Cowslip) WHERE c.chestnutTide = v SET c.small = 1 RETURN v, count(c) AS n ORDER BY v", false),
    ] {
        let (subject, oracle) = (estate(), walked());
        let (r, c) = counted(&subject, statement);
        let (or, _) = counted(&oracle, statement);
        assert_eq!(count(&c, KEPT), 0, "{statement}: {c:#?}");
        assert_eq!(count(&c, TESTED) > 0, tested_by_row, "{statement}: {c:#?}");
        assert_eq!(r.rows, or.rows, "{statement}");
        assert_eq!(everything(&subject), everything(&oracle), "{statement}");
    }
    // One driving row: nothing would ask the scan a second time. A CALL
    // body runs its clauses once for each row of its own.
    for statement in [
        "MATCH (c:Cowslip {chestnutTide: 'c7'}) MATCH (f:Cairn) WHERE f.cve = c.chestnutTide SET f.one = 1 RETURN count(f) AS n",
        "UNWIND ['c1', 'c2', 'c3'] AS v CALL { WITH v MATCH (f:Cairn) WHERE f.cve = v SET f.sub = 1 RETURN count(f) AS n } RETURN v, n ORDER BY v",
    ] {
        let (subject, oracle) = (estate(), walked());
        let (r, c) = counted(&subject, statement);
        let (or, _) = counted(&oracle, statement);
        assert_eq!(count(&c, KEPT), 0, "{statement}: {c:#?}");
        assert!(count(&c, TESTED) > 0, "{statement}: {c:#?}");
        assert_eq!(r.rows, or.rows, "{statement}");
        assert_eq!(everything(&subject), everything(&oracle), "{statement}");
    }
    // Two labels: every tenth finding is `:Flagged` as well.
    let two = |g: Graph| {
        run(&g, "MATCH (f:Cairn) WHERE f.fid % 10 = 0 SET f:Flagged");
        let out = counted(&g, "UNWIND ['c5', 'c10'] AS v MATCH (f:Cairn:Flagged) WHERE f.cve = v SET f.two = 1 RETURN v, count(f) AS n ORDER BY v");
        (out.0.rows, out.1, everything(&g))
    };
    let (rows, c, after) = two(estate());
    let (orows, _, oafter) = two(walked());
    assert_eq!(count(&c, KEPT), 0, "{c:#?}");
    assert_eq!((rows, after), (orows, oafter));

    // A transaction that has written to the label: no column is read, and
    // its own finding is joined. One that has written to another label
    // keeps its one scan (ledger L-2519).
    let in_a_transaction = |g: &Graph, earlier: &str| {
        g.begin_txn().expect("begin");
        run(g, earlier);
        let (r, c) = counted(g, "UNWIND ['c1', 'c2'] AS v MATCH (f:Cairn) WHERE f.cve = v SET f.t = 1 RETURN v, f.fid AS f ORDER BY v, f");
        g.commit_txn().expect("commit");
        (r.rows, c)
    };
    let to_the_label = "CREATE (:Cairn {fid: 999, cve: 'c1', status: 'open', code: 1})";
    let (rows, c) = in_a_transaction(&estate(), to_the_label);
    let (orows, _) = in_a_transaction(&walked(), to_the_label);
    assert_eq!(count(&c, KEPT) + count(&c, TESTED), 0, "{c:#?}");
    assert!(rows.contains(&vec![Value::Str("c1".into()), Value::Int(999)]), "its own finding is joined");
    assert_eq!(rows, orows);
    let to_another = "CREATE (:Aside {fid: 999, cve: 'c1'})";
    let (rows, c) = in_a_transaction(&estate(), to_another);
    let (orows, _) = in_a_transaction(&walked(), to_another);
    assert_eq!(count(&c, KEPT), 1, "{c:#?}");
    assert!(!rows.is_empty(), "the premise: the join finds findings");
    assert_eq!(rows, orows);

    // An equality on an encrypted property is no join a column may answer.
    let sealed = |on: bool| {
        let rng = Arc::new(SystemKeyRng::new());
        let store = Store::with_at_rest(AtRest::new(
            Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
                Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            )),
            Arc::new(|| 1),
        ));
        let g = Graph::new(store.clone(), Realm(7), Namespace(1));
        g.set_writer_column_filter(on);
        let ring = Arc::clone(store.at_rest().expect("at rest").ring());
        ring.provision(Realm(7), 1).expect("tenant key");
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        let mut catalog = ColumnCatalog::default();
        catalog.columns.insert("email".to_string(), ColumnDef {
            mode: Mode::Searchable,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        });
        g.set_columns(catalog).expect("columns");
        g
    };
    let held: BTreeSet<String> = ["email".to_string()].into_iter().collect();
    let grants = ColumnGrants { decrypt: held.clone(), search: held };
    let as_session = |g: &Graph, src: &str| {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let (r, c) = engram_observe::with_counters(|| g.with_columns(&grants, || run_query(g, &q, BTreeMap::new())));
        (r.expect("keys").0.map(|r| r.rows).map_err(|e| e.to_string()), c)
    };
    let (subject, oracle) = (sealed(true), sealed(false));
    for g in [&subject, &oracle] {
        as_session(g, "UNWIND range(1, 100) AS i CREATE (:User {n: i, email: 'u' + toString(i % 20) + '@x'})").0.expect("seed");
    }
    let by_email = "UNWIND ['u3@x', 'u7@x'] AS v MATCH (u:User) WHERE u.email = v SET u.m = 1 RETURN count(u) AS n";
    let (r, c) = as_session(&subject, by_email);
    let (or, _) = as_session(&oracle, by_email);
    assert_eq!(count(&c, KEPT), 0, "a scan was kept by an encrypted property: {c:#?}");
    assert_eq!(r, or);
    assert_eq!(r, Ok(vec![vec![Value::Int(10)]]), "five users hold each of the two addresses");
}

/// THE BUCKET IS NEVER FINER THAN `=`. A member is found for a row only
/// through its bucket, so wherever `=` is True of a member's value and a
/// row's value the two must share a key; the whole WHERE then decides. Shown
/// at the edges and not assumed: an integer past 2^53 against the float
/// beside it and the reverse, negative zero against zero, a list against
/// the list that holds a float where it holds an integer, an instant
/// against the same instant under another offset, a boolean against 1, a
/// date against itself. AND THE CATCH-ALL IS A BUCKET, NOT A MISS: two
/// durations, a kind the key does not vouch for, share the one bucket of
/// every such kind; the row that equals one finds it there, the WHERE turns
/// the other away, and no number finds either. Each against the lever-off
/// run, which tests every member by `=` itself; and against the walk, with
/// both levers off.
#[test]
fn a_bucket_is_never_finer_than_equality() {
    let edges = |scan: bool, filter: bool| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_writer_clause_scan(scan);
        g.set_writer_column_filter(filter);
        for q in [
            "UNWIND range(1, 40) AS i CREATE (:Edge {k: i, v: i})",
            "CREATE (:Edge {k: 101, v: 9007199254740993}), (:Edge {k: 102, v: 9007199254740992.0}), (:Edge {k: 103, v: 9007199254740992})",
            "CREATE (:Edge {k: 104, v: -0.0}), (:Edge {k: 105, v: 0}), (:Edge {k: 106, v: 0.0})",
            "CREATE (:Edge {k: 107, v: [1, 2]}), (:Edge {k: 108, v: [1.0, 2]}), (:Edge {k: 109, v: [1, 2.5]})",
            "CREATE (:Edge {k: 110, v: datetime('2026-01-01T00:00:00Z')}), (:Edge {k: 111, v: datetime('2026-01-01T01:00:00+01:00')})",
            "CREATE (:Edge {k: 112, v: true}), (:Edge {k: 113, v: 1}), (:Edge {k: 114, v: '1'})",
            "CREATE (:Edge {k: 115, v: date('2026-01-01')}), (:Edge {k: 116, v: duration('P1D')}), (:Edge {k: 117, v: duration('P2D')})",
        ] {
            run(&g, q);
        }
        let probes = "WITH [9007199254740993, 9007199254740992.0, 9007199254740992, -0.0, 0, 0.0, [1, 2], [1.0, 2], [1, 2.5], \
                      datetime('2026-01-01T00:00:00Z'), datetime('2026-01-01T01:00:00+01:00'), true, 1, 1.0, '1', 7, 7.0, \
                      date('2026-01-01'), duration('P1D'), duration('P2D')] AS xs \
                      UNWIND range(0, 19) AS i WITH i, xs[i] AS x MATCH (e:Edge) WHERE e.v = x SET e.hits = coalesce(e.hits, 0) + 1 \
                      RETURN i, e.k AS k";
        let (r, c) = counted(&g, probes);
        let after = run(&g, "MATCH (e:Edge) WHERE e.hits IS NOT NULL RETURN e.k AS k, e.hits AS hits ORDER BY k");
        (format!("{:?}", r.rows), format!("{:?}", after.rows), c)
    };
    let (rows, after, c) = edges(true, true);
    let (orows, oafter, oc) = edges(false, true);
    let (wrows, wafter, _) = edges(false, false);
    assert_eq!(count(&c, KEPT), 1, "{c:#?}");
    assert_eq!(count(&c, LOOKED_UP), 20, "{c:#?}");
    assert_eq!(count(&oc, KEPT), 0, "{oc:#?}");
    assert_eq!(rows, orows, "a row of the lever-off run was found in no bucket, or one more was");
    assert_eq!(after, oafter);
    assert_eq!(rows, wrows, "and the walk's, with both levers off");
    assert_eq!(after, wafter);
    // The probes answer something at each edge that joins by `=`: the
    // zeroes join each other, and 1 joins neither `true` nor '1'.
    assert!(after.contains("[Int(104), Int(3)]") && after.contains("[Int(105), Int(3)]") && after.contains("[Int(106), Int(3)]"), "{after}");
    assert!(after.contains("[Int(112), Int(1)]") && after.contains("[Int(114), Int(1)]"), "{after}");
    // The date is found by the date alone. The catch-all: each duration is
    // found by its own probe alone, once, though the two sit in one bucket.
    assert!(after.contains("[Int(115), Int(1)]"), "{after}");
    assert!(after.contains("[Int(116), Int(1)]") && after.contains("[Int(117), Int(1)]"), "{after}");
}
