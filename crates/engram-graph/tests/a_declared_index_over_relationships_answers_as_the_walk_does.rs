//! A DECLARED INDEX OVER A PROPERTY OF RELATIONSHIPS gives a pattern of one hop the rows the walk of
//! every relationship of the type gives: in each direction and in none, for a loop, for each kind of
//! value, one, a list, a range and a beginning, before and after writes, in the writer's own
//! transaction and at a snapshot others have written past; and to a session what it may see.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, Visibility, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

const SOUGHT: &str = "interp.relationships sought by a declared index";
const READ: &str = "interp.relationships read that a declared index named";
const BUILT: &str = "graph.relationship index built";

const DECLARED: [&str; 2] = ["CREATE INDEX link_p FOR ()-[r:LINK]-() ON (r.p)", "CREATE INDEX held_p FOR ()-[r:HELD]-() ON (r.p, r.q)"];

/// What the `i`th relationship has for `p`: five kinds beside each other.
const VALUES: &str = "[i % 600, 'x' + toString(i % 600), toFloat(i % 600 - 2) / 2, date('2026-01-01') + duration({days: i % 600}), [i % 600, 1]][i % 5]";

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Three thousand relationships of each of two types among a thousand nodes, a tenth of the nodes
/// `Odd` and a tenth `Secret`; loops among them.
fn links(g: &Graph) {
    run(g, "CREATE INDEX item_k FOR (n:Item) ON (n.k)");
    run(g, "UNWIND range(0, 999) AS i CREATE (n:Item {k: i})");
    run(g, "MATCH (n:Item) WHERE n.k % 10 = 3 SET n:Odd");
    run(g, "MATCH (n:Item) WHERE n.k % 10 = 7 SET n:Secret");
    for ty in ["LINK", "HELD"] {
        run(
            g,
            &format!(
                "UNWIND range(0, 2999) AS i MATCH (a:Item {{k: i % 1000}}) \
                 MATCH (b:Item {{k: CASE WHEN i % 7 = 0 THEN i % 1000 ELSE i * 7 % 1000 END}}) \
                 CREATE (a)-[:{ty} {{k: i, q: i % 11, p: {VALUES}}}]->(b)"
            ),
        );
    }
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for d in DECLARED {
        run(&g, d);
    }
    links(&g);
    g
}

/// `src` by the index, held to the walk's rows, whose order nobody promised; its rows, and how often
/// the index was sought and how many relationships were read for it.
fn held(g: &Graph, src: &str, when: &str) -> (Rows, u64, u64) {
    let sorted = |mut rows: Rows| {
        rows.sort_by_key(|row| format!("{row:?}"));
        rows
    };
    g.set_property_seek(false);
    let is = sorted(run(g, src));
    g.set_property_seek(true);
    let (got, c) = engram_observe::with_counters(|| sorted(run(g, src)));
    assert_eq!(got, is, "{when}: the index answers otherwise than the walk: `{src}`");
    let n = |k: &str| c.get(k).copied().unwrap_or(0);
    MADE.with(|made| made.set(made.get() + n(BUILT)));
    (is, n(SOUGHT), n(READ))
}

std::thread_local! {
    /// How many indexes the questions of [`held`] made: a recorder around it sees none of theirs.
    static MADE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A question for `V`, and whether the index is sought for it.
const ASKS: [(&str, bool); 13] = [
    ("MATCH ()-[r:LINK {p: V}]->() RETURN r.k AS k", true),
    ("MATCH (a)-[r:LINK]->(b) WHERE r.p = V RETURN a.k, r.k, b.k", true),
    ("MATCH (a)<-[r:LINK {p: V}]-(b) RETURN a.k, r.k, b.k", true),
    ("MATCH (a)-[r:LINK {p: V}]-(b) RETURN a.k, r.k, b.k", true),
    ("MATCH (a)-[r:LINK {p: V}]-(a) RETURN a.k, r.k", true),
    ("MATCH (a:Odd)-[r:LINK]-(b:Item) WHERE V = r.p AND r.q < 8 RETURN a.k, r.k, b.k", true),
    ("MATCH ()-[r:LINK|HELD {p: V}]->() RETURN type(r) AS t, r.k", true),
    ("MATCH ()-[r:LINK {p: V}]->() RETURN count(r) AS n, sum(r.k) AS s", true),
    ("MATCH ()-[r:HELD]->() WHERE r.p IN [V, 'x1', null, 3] RETURN r.k", true),
    ("OPTIONAL MATCH ()-[r:LINK {p: V}]->(b:Odd) RETURN r.k, b.k", true),
    ("UNWIND [V, 3, 'x1'] AS v MATCH ()-[r:LINK {p: v}]->(b) RETURN v, r.k, b.k", true),
    ("MATCH (a)-[r:LINK {p: V}]->(b)-[s:LINK]->(c) RETURN r.k, s.k, c.k", false),
    ("MATCH (a)-[r:LINK {p: V}]->(b), (c)-[s:HELD {p: V}]->(d) RETURN r.k, s.k", true),
];

/// Of each kind, one value written two ways, none that there is, and what equals nothing.
const SOUGHT_FOR: [&str; 10] =
    ["5", "5.0", "2.5", "'x6'", "date('2026-01-09')", "[14, 1]", "[14.0, 1.0]", "'nowhere'", "0.0 / 0.0", "null"];

fn ask_all(g: &Graph, when: &str) {
    for v in SOUGHT_FOR {
        for (ask, by_the_index) in ASKS {
            let (_, sought, _) = held(g, &ask.replace('V', v), when);
            // A null has no key, and is asked of every relationship.
            assert_eq!(sought > 0, by_the_index && (v != "null" || ask.contains("IN [") || ask.contains("UNWIND")), "{when}, {v}: `{ask}`");
        }
    }
    for (by, ranged) in [
        ("r.p > 590", true),
        ("r.p >= 595.0", true),
        ("r.p < 6", true),
        ("r.p <= 5", true),
        ("297.5 <= r.p AND r.p < 299", false),
        ("r.p STARTS WITH 'x59'", true),
        ("r.p > 'x597'", true),
        ("r.p >= date('2027-08-20')", true),
        ("r.p < date('2026-01-05')", true),
        ("r.p > [590, 1]", false),
        ("r.p >= 0", false),
    ] {
        for hop in ["()-[r:LINK]->()", "(a)-[r:LINK]-(b)"] {
            let (rows, sought, _) = held(g, &format!("MATCH {hop} WHERE {by} RETURN r.k"), when);
            assert!(!rows.is_empty(), "the premise: `{by}` holds of some");
            assert!(sought > 0 || !ranged, "{when}: `{by}` was asked of every relationship");
        }
    }
}

#[test]
fn an_index_over_relationships_answers_as_the_walk_does() {
    let g = graph();
    ask_all(&g, "built");
    let (rows, sought, read) = held(&g, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k", "built");
    assert_eq!((rows.len(), sought, read), (10, 1, 10), "each relationship that holds it, whole or as a fraction, and no other");
    for w in [
        "MATCH ()-[r:LINK]->() WHERE r.k % 97 = 0 SET r.p = 5",
        "MATCH ()-[r:LINK]->() WHERE r.k % 89 = 0 REMOVE r.p",
        "MATCH ()-[r:LINK]->() WHERE r.k % 83 = 0 SET r.p = 'x6'",
        "MATCH ()-[r:LINK]->() WHERE r.k % 79 = 0 SET r = {k: r.k, p: [14, 1]}",
        "MATCH ()-[r:LINK]->() WHERE r.k % 73 = 0 DELETE r",
        "MATCH (n:Item) WHERE n.k % 71 = 0 DETACH DELETE n",
        "MATCH (a:Item {k: 1}) MATCH (b:Item {k: 2}) CREATE (a)-[:LINK {k: 9000, p: 5}]->(b), (a)-[:LINK {k: 9001, p: 2.5}]->(a)",
    ] {
        run(&g, w);
        held(&g, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k", w);
    }
    ask_all(&g, "written since");
    assert!(MADE.with(std::cell::Cell::take) > 0, "the premise: made, and seen to be");
    ask_all(&g, "again");
    assert_eq!(MADE.with(std::cell::Cell::take), 0, "carried forward and not made again");
    // A node that is named has few relationships of its own: whichever is read, the rows are the same.
    for v in SOUGHT_FOR {
        held(&g, &format!("MATCH (a:Item {{k: 9}})-[r:LINK {{p: {v}}}]-(b) RETURN r.k, b.k"), "from a node that is named");
        held(&g, &format!("MATCH (a:Item {{k: 9}}) MATCH (a)-[r:LINK]-(b) WHERE r.p = {v} RETURN r.k, b.k"), "from a node bound before");
    }
    // One holds a value under no key: a list is asked of every relationship.
    run(&g, "MATCH ()-[r:LINK]->() WHERE r.k % 67 = 0 SET r.p = [0.0 / 0.0]");
    for v in SOUGHT_FOR {
        held(&g, &format!("MATCH ()-[r:LINK {{p: {v}}}]->() RETURN r.k"), "beside a value under no key");
    }
}

/// WHAT IT WRITES by such a pattern is what the walk would have it write, one statement after another.
#[test]
fn a_write_by_an_index_changes_what_the_walk_would() {
    let (by_index, by_walk) = (graph(), graph());
    by_walk.set_relationship_indexes(false);
    run(&by_index, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k");
    for w in [
        "MATCH ()-[r:LINK {p: 5}]->() SET r.p = 6, r.seen = 1",
        "UNWIND [6, 'x6', 2.5] AS v MATCH ()-[r:LINK {p: v}]->() SET r.seen = coalesce(r.seen, 0) + 1",
        "MATCH (a)-[r:LINK]-(b) WHERE r.p = 6 SET a.touched = 1",
        "MATCH ()-[r:LINK {p: 'x6'}]->() DELETE r",
    ] {
        let (_, c) = engram_observe::with_counters(|| run(&by_index, w));
        assert!(c.contains_key(SOUGHT), "the premise: sought by the index: `{w}`");
        run(&by_walk, w);
        for all in ["MATCH ()-[r]->() RETURN type(r) AS t, r.k AS k, r.p AS p, r.seen AS s ORDER BY t, k", "MATCH (n) RETURN n.k AS k, n.touched AS t ORDER BY k"] {
            assert_eq!(run(&by_index, all), run(&by_walk, all), "after `{w}`");
        }
    }
}

/// A TRANSACTION FINDS WHAT WAS THERE AS IT BEGAN, whatever others have made of it since, by the index of
/// its graph, and what it wrote itself; and nothing of what others gave the value. As a server reads for
/// one: on its graph while that stands, and after on its view.
#[test]
fn a_transaction_finds_what_was_there_as_it_began() {
    let g = Arc::new(graph());
    let ask = "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k";
    let first = held(&g, ask, "before").0;
    let (txn, at) = g.open_txn_at();
    let (txn, began) = g.with_txn(txn, || held(&g, ask, "in it, as it began"));
    assert_eq!((&began.0, began.1), (&first, 1));
    for beside in [
        "MATCH ()-[r:LINK {p: 5}]->() SET r.p = 'gone'",
        "MATCH ()-[r:LINK]->() WHERE r.k = 1000 SET r.p = 5",
        "MATCH ()-[r:LINK {k: 5}]->() DELETE r",
    ] {
        run(&g, beside);
        // Carried over what was written, for everybody.
        held(&g, ask, beside);
    }
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view");
    let (txn, after) = g.with_txn(txn, || held(&view, ask, "in it, others having written"));
    assert_eq!((&after.0, after.1), (&first, 1), "a relationship was missed that held the value as the transaction began");
    // One dropped since is made again for no view, and nothing would let go of it.
    run(&g, "DROP INDEX link_p");
    let (txn, dropped) = g.with_txn(txn, || held(&view, ask, "in it, the index dropped"));
    assert_eq!((&dropped.0, dropped.1), (&first, 0));
    assert_eq!(g.index_snapshots_over_for_test("p"), 0, "a view had an index made that its graph has no more");
    g.rollback_owned(txn);
    run(&g, DECLARED[0]);

    let (txn, (own, c)) = g.with_txn(g.open_txn(), || {
        // Looked for before it writes, so that its relationships are registered.
        run(&g, ask);
        run(&g, "MATCH ()-[r:LINK]->() WHERE r.k = 2001 SET r.p = 5");
        run(&g, "MATCH (a:Item {k: 1}) MATCH (b:Item {k: 2}) CREATE (a)-[:LINK {k: 9000, p: 5}]->(b)");
        engram_observe::with_counters(|| run(&g, ask))
    });
    assert!(c.contains_key(SOUGHT), "the premise: by the index, after it wrote");
    for k in [2_001, 9_000] {
        assert!(own.contains(&vec![Value::Int(k)]), "its own write is not found: {k} among {own:?}");
    }
    g.rollback_owned(txn);
    assert!(!held(&g, ask, "undone").0.contains(&vec![Value::Int(2_001)]));
}

/// ONE LOOKED FOR A VALUE, DID NOT FIND IT AND WROTE; ANOTHER GAVE IT to a relationship that was there,
/// or to a new one, and committed first: the first is refused as it is by the walk.
#[test]
fn a_value_given_beside_a_look_refuses_its_commit() {
    let refused = |by_the_index: bool, beside: &str| {
        let g = graph();
        g.set_precision_locking(true);
        g.set_relationship_indexes(by_the_index);
        run(&g, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k");
        let (txn, c) = g.with_txn(g.open_txn(), || {
            let (_, c) = engram_observe::with_counters(|| run(&g, "MATCH ()-[r:LINK {p: 'new'}]->() SET r.seen = 1"));
            run(&g, "CREATE (:Kept)");
            c
        });
        assert_eq!(c.contains_key(SOUGHT), by_the_index, "the premise: by the index, or not");
        run(&g, beside);
        matches!(g.commit_owned(txn), Err(GraphError::TxnConflict))
    };
    for (beside, is) in [
        ("MATCH ()-[r:LINK]->() WHERE r.k = 1000 SET r.p = 'new'", true),
        ("MATCH (a:Item {k: 1}) MATCH (b:Item {k: 2}) CREATE (a)-[:LINK {k: 9000, p: 'new'}]->(b)", true),
        ("MATCH ()-[r:HELD]->() WHERE r.k = 1000 SET r.p = 'new'", false),
    ] {
        assert_eq!(refused(false, beside), is, "the premise, by the walk: `{beside}`");
        assert_eq!(refused(true, beside), is, "a look by the index was not held to its commit: `{beside}`");
    }
}

/// A WRITE THAT SAYS WHICH NODE its relationship begins at is held to that node's relationships, as by
/// the walk, whether an index is there or not: a value given at another node refuses nothing.
#[test]
fn a_write_from_a_node_that_is_named_is_held_to_its_relationships_alone() {
    let refused = |by_the_index: bool, beside: &str| {
        let g = graph();
        g.set_precision_locking(true);
        g.set_relationship_indexes(by_the_index);
        run(&g, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k");
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            run(&g, "MATCH (a:Item {k: 9})-[r:LINK {p: 'new'}]->() SET r.seen = 1");
            run(&g, "CREATE (:Kept)");
        });
        run(&g, beside);
        matches!(g.commit_owned(txn), Err(GraphError::TxnConflict))
    };
    let elsewhere = "MATCH ()-[r:LINK]->() WHERE r.k = 1000 SET r.p = 'new'";
    assert!(!refused(false, elsewhere), "the premise, by the walk");
    for beside in [elsewhere, "MATCH ()-[r:LINK]->() WHERE r.k = 1009 SET r.p = 'new'"] {
        assert_eq!(refused(true, beside), refused(false, beside), "an index changed what a named node's write is held to: `{beside}`");
    }
}

/// A SESSION sees no relationship to a node it may not see, in no count either, is given nothing by an
/// index over a type it may not know of, and is refused what it may not read.
#[test]
fn a_session_is_given_what_it_may_see() {
    let g = graph();
    let hides = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    let mut hidden = 0;
    for v in ["5", "'x6'", "'x1'", "date('2026-01-09')"] {
        for ask in ["MATCH (a)-[r:LINK {p: V}]-(b) RETURN r.k", "MATCH ()-[r:LINK {p: V}]->() RETURN r.k", "MATCH ()-[r:LINK {p: V}]->() RETURN count(*) AS n"] {
            let src = ask.replace('V', v);
            let all = held(&g, &src, "to all").0;
            let (seen, sought, _) = with_access(Some(Arc::clone(&hides)), || held(&g, &src, "to a session"));
            assert!(sought > 0, "the premise: by the index: `{src}`");
            hidden += usize::from(seen != all);
        }
    }
    assert!(hidden > 0, "the premise: something was hidden");
    let types = Arc::new(AccessScope {
        types: Visibility { only: None, hidden: ["LINK".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    let (rows, sought, _) = with_access(Some(types), || held(&g, "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k", "to one who may not see the type"));
    assert_eq!((rows.len(), sought), (0, 0), "sought by an index the session may not know of");
    let denies = Arc::new(AccessScope { denied_props: ["p".to_string()].into_iter().collect(), ..AccessScope::default() });
    let stmt = parse_any("MATCH ()-[r:LINK {p: 5}]->() RETURN r.k").expect("parse");
    let (refused, c) = with_access(Some(denies), || engram_observe::with_counters(|| run_stmt(&g, &stmt, BTreeMap::new())));
    assert!(refused.is_err() && !c.contains_key(SOUGHT), "a property the session may not read was sought: {c:?}");
}

/// AN ENCRYPTED PROPERTY IS IN NO INDEX, declared before it was encrypted or not, and the one that was
/// made of it is gone. None is made of what is sealed either, which no statement could use and each
/// would make again: the walk answers, with what was written before and since. SEARCHABLE, for a value is
/// asked for only of that: RANDOMIZED refuses it before a plan is made. One dropped is sought no more.
#[test]
fn an_encrypted_property_and_a_dropped_index_are_not_sought() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    for d in DECLARED {
        run(&g, d);
    }
    links(&g);
    let ask = "MATCH ()-[r:LINK {p: 5}]->() RETURN r.k";
    // One refused is sought by nothing, and says nothing of an index: it fails here.
    let sought = |g: &Graph| engram_observe::with_counters(|| drop(run(g, ask))).1.contains_key(SOUGHT);
    assert!(sought(&g), "the premise: sought while it is in the clear");
    let sorted = |mut rows: Rows| {
        rows.sort_by_key(|row| format!("{row:?}"));
        rows
    };
    let mut rows = run(&g, ask);
    assert!(rows.len() > 5, "the premise: some hold the value");
    let held_before = g.memory_report().range_indexes;
    let mut cat = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert("p".into(), ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending });
    g.set_columns(cat).expect("columns");
    assert!(g.memory_report().range_indexes < held_before, "the index made of it is held yet");
    assert!(g.encrypt_existing("p").expect("the backfill").rewritten > 0, "the premise: what was written is sealed");
    let may = ColumnGrants { decrypt: ["p".to_string()].into_iter().collect(), search: Default::default() };
    let write = "MATCH (a:Item {k: 1}), (b:Item {k: 2}) CREATE (a)-[:LINK {k: 9000, q: 0, p: 5}]->(b)";
    g.with_columns(&may, || run(&g, write)).expect("keys");
    rows.push(vec![Value::Int(9000)]);
    let ((got, c), _) = g.with_columns(&may, || engram_observe::with_counters(|| run(&g, ask))).expect("keys");
    assert_eq!(sorted(got), sorted(rows), "one who may read it is not given those that hold the value");
    assert!(!c.contains_key(SOUGHT), "an encrypted property was sought by an index");
    assert!(!c.contains_key(BUILT), "an index was made of an encrypted property's sealed values, for nothing");

    let g = graph();
    assert!(sought(&g));
    run(&g, "DROP INDEX link_p");
    assert!(!sought(&g), "sought by an index that was dropped");
}
