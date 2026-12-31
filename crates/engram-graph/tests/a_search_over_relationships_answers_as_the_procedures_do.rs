//! `MATCH ()-[r:T]->() SEARCH r IN (…)` ANSWERS WHAT THE TWO PROCEDURES OVER
//! RELATIONSHIPS ANSWER, by a full-text index and by a vector index.
//!
//! * each hit is one row, in the ranking's order, however the pattern draws
//!   the relationship, a loop and a pattern without an arrow included;
//! * the pattern's types, its properties and its WHEREs are asked of the hits
//!   and never widen the search; an OPTIONAL one keeps its row with nulls;
//! * what it binds is a relationship to every clause after it, and to the
//!   check of encrypted properties, whose blind index answers a relationship's
//!   equality by relationships' ids;
//! * anything said of the nodes beside it, a repeated relationship, a longer
//!   path and an in-index WHERE are refused by name, and so is an index over
//!   nodes, as a node's SEARCH refuses one over relationships;
//! * a session that sees only some rows is refused it whatever the graph holds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, Visibility, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn said(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).map_err(|e| e.to_string())?;
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    said(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

const SETUP: &[&str] = &[
    "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT|LENT]-() ON EACH [r.note]",
    "CREATE VECTOR INDEX bearings FOR ()-[r:SENT|LENT]-() ON r.bearing",
    "CREATE FULLTEXT INDEX depots FOR (d:Depot) ON EACH [d.name]",
    "CREATE VECTOR INDEX places FOR (d:Depot) ON d.place",
    // Three nodes first, so that a relationship's id is another node's too.
    "CREATE (:Depot {name: 'north', place: [1.0, 0.0]}), (:Depot {name: 'south', place: [0.0, 1.0]}), (:Depot {name: 'east late', place: [1.0, 1.0]})",
    "MATCH (n:Depot {name: 'north'}), (s:Depot {name: 'south'}), (e:Depot {name: 'east late'}) \
     CREATE (n)-[:SENT {k: 1, note: 'late late', bearing: [1.0, 0.0]}]->(s), \
            (s)-[:LENT {k: 2, note: 'late parcel', bearing: [1.0, 0.2]}]->(e), \
            (e)-[:SENT {k: 3, note: 'late crate of salt', bearing: [1.0, 0.6]}]->(e), \
            (e)-[:SENT {k: 4, note: 'salt', bearing: [0.0, 1.0]}]->(n), \
            (n)-[:OWED {k: 5, note: 'late late late', bearing: [1.0, 0.0]}]->(e)",
];

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in SETUP {
        run(&g, q);
    }
    g
}

/// The two kinds of index: what a SEARCH says of each, and the procedure that
/// answers the same.
const KINDS: [(&str, &str); 2] = [
    ("FULLTEXT INDEX notes FOR 'late'", "CALL db.index.fulltext.queryRelationships('notes', 'late', {limit: 9})"),
    ("VECTOR INDEX bearings FOR [1.0, 0.0]", "CALL db.index.vector.queryRelationships('bearings', 9, [1.0, 0.0])"),
];

/// Each hit once, by its `k`.
fn ks(rows: &[Vec<Value>]) -> Vec<i64> {
    rows.iter()
        .map(|r| match &r[0] {
            Value::Int(k) => *k,
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn each_hit_is_one_row_however_the_relationship_is_drawn() {
    let g = graph();
    for (index, call) in KINDS {
        let want = run(&g, &format!("{call} YIELD relationship AS r, score RETURN r.k AS k, score"));
        assert!(want.len() >= 3, "{want:?}");
        for drawn in ["()-[r]->()", "()<-[r]-()", "()-[r]-()", "()-[r:SENT|LENT]->()", "()-[r:LENT|SENT]-()"] {
            let q = format!("MATCH {drawn} SEARCH r IN ({index} LIMIT 9) SCORE AS score RETURN r.k AS k, score");
            assert_eq!(run(&g, &q), want, "`{q}` answers otherwise than the procedure");
        }
        // The pattern's type, its map and both WHEREs are asked of the hits.
        let asked: [(String, &dyn Fn(i64) -> bool); 4] = [
            (format!("MATCH ()-[r:SENT]->() SEARCH r IN ({index} LIMIT 9) RETURN r.k"), &|k| k != 2),
            (format!("MATCH ()-[r {{k: 3}}]->() SEARCH r IN ({index} LIMIT 9) RETURN r.k"), &|k| k == 3),
            (
                format!("MATCH ()-[r]->() WHERE r.k > 1 SEARCH r IN ({index} LIMIT 9) WHERE r.k < 4 RETURN r.k"),
                &|k| k > 1 && k < 4,
            ),
            (format!("MATCH ()-[r:OWED]->() SEARCH r IN ({index} LIMIT 9) RETURN r.k"), &|_| false),
        ];
        for (q, keeps) in asked {
            let kept: Vec<i64> = ks(&want).into_iter().filter(|k| keeps(*k)).collect();
            assert_eq!(ks(&run(&g, &q)), kept, "`{q}`");
        }
        // They never widen it: the best is not of the type, and nobody else
        // steps up.
        let one = format!("MATCH ()-[r:LENT]->() SEARCH r IN ({index} LIMIT 1) RETURN r.k");
        assert_eq!(run(&g, &one), Vec::<Vec<Value>>::new(), "`{one}`");
        let optional = format!("OPTIONAL MATCH ()-[r:LENT]->() SEARCH r IN ({index} LIMIT 1) SCORE AS s RETURN r, s");
        assert_eq!(run(&g, &optional), [[Value::Null, Value::Null]], "`{optional}`");
    }
    let page = "MATCH ()-[r]->() SEARCH r IN (FULLTEXT INDEX notes FOR 'late' SKIP 1 LIMIT 1) RETURN r.k";
    assert_eq!(ks(&run(&g, page)), [2], "the second of the ranking");
}

#[test]
fn what_it_binds_is_a_relationship_to_the_clauses_after_it() {
    let g = graph();
    let first = "SEARCH r IN (FULLTEXT INDEX notes FOR 'parcel' LIMIT 1)";
    let s = |x: &str| Value::Str(x.into());
    let walked = said(&g, &format!("MATCH ()-[r]->() {first} MATCH (a)-[r]->(b) RETURN a.name, b.name"));
    assert_eq!(walked, Ok(vec![vec![s("south"), s("east late")]]), "a MATCH after it doesn't take what it binds for a relationship");
    let ends = run(&g, &format!("MATCH ()-[r]-() {first} RETURN type(r), startNode(r).name, endNode(r).name"));
    assert_eq!(ends, [[s("LENT"), s("south"), s("east late")]]);
    let as_a_node = said(&g, &format!("MATCH ()-[r]->() {first} MATCH (r)-->(b) RETURN b"));
    assert!(as_a_node.is_err(), "a MATCH after it takes it for a node: {as_a_node:?}");
    run(&g, &format!("MATCH ()-[r]->() {first} SET r.seen = true"));
    assert_eq!(ks(&run(&g, "MATCH ()-[r]->() WHERE r.seen RETURN r.k")), [2]);
    assert_eq!(run(&g, "MATCH (n) WHERE n.seen RETURN count(n)"), [[Value::Int(0)]]);
}

#[test]
fn what_no_search_over_relationships_is_is_refused_by_name() {
    let g = graph();
    const SHAPE: &str = "a single relationship between nodes without a name, a label or a property";
    let search = "SEARCH r IN (FULLTEXT INDEX notes FOR 'late' LIMIT 9) RETURN r.k";
    let mut asked: Vec<(String, &str)> = [
        "(a)-[r]->()", "()-[r]->(b)", "(:Depot)-[r]->()", "()-[r]->(:Depot)", "()-[r]->({name: 'south'})", "()-[r*1..2]->()",
        "()-[r]->()-->()", "()-[r]->(), ()", "p = ()-[r]->()",
    ]
    .iter()
    .map(|pattern| (format!("MATCH {pattern} {search}"), SHAPE))
    .collect();
    asked.extend([
        ("MATCH ()-[x]->() SEARCH r IN (FULLTEXT INDEX notes FOR 'late' LIMIT 9) RETURN x".into(), "invalid search variable reference"),
        ("MATCH ()-[r]->() SEARCH r IN (FULLTEXT INDEX notes FOR 'late' WHERE r.k > 1 LIMIT 9) RETURN r".into(), "no WHERE inside a FULLTEXT"),
        ("MATCH ()-[r]->() SEARCH r IN (VECTOR INDEX bearings FOR [1.0, 0.0] WHERE r.k > 1 LIMIT 9) RETURN r".into(), "no WHERE inside a SEARCH over relationships"),
        ("MATCH ()-[r]->() SEARCH r IN (FULLTEXT INDEX depots FOR 'late' LIMIT 9) RETURN r".into(), "node fulltext index"),
        ("MATCH ()-[r]->() SEARCH r IN (VECTOR INDEX places FOR [1.0, 0.0] LIMIT 9) RETURN r".into(), "node vector index"),
        ("MATCH (r) SEARCH r IN (FULLTEXT INDEX notes FOR 'late' LIMIT 9) RETURN r".into(), "relationship fulltext index"),
        ("MATCH (r) SEARCH r IN (VECTOR INDEX bearings FOR [1.0, 0.0] LIMIT 9) RETURN r".into(), "relationship vector index"),
    ]);
    for (q, says) in asked {
        let got = said(&g, &q);
        assert!(got.as_ref().is_err_and(|e| e.contains(says)), "`{q}`\n  said: {got:?}\n  want: {says}");
    }
}

#[test]
fn a_session_that_sees_some_rows_is_refused_it_whatever_the_graph_holds() {
    let (full, bare) = (graph(), Graph::new(Store::new(), Realm(7), Namespace(1)));
    for denied in [
        AccessScope { types: Visibility { only: None, hidden: BTreeSet::from(["LENT".to_string()]) }, ..AccessScope::default() },
        AccessScope { labels: Visibility { only: None, hidden: BTreeSet::from(["Depot".to_string()]) }, ..AccessScope::default() },
        AccessScope { denied_props: BTreeSet::from(["note".to_string()]), ..AccessScope::default() },
        AccessScope { denied_props: BTreeSet::from(["price".to_string()]), ..AccessScope::default() },
    ] {
        let scope = Arc::new(denied);
        for (index, _) in KINDS {
            let q = format!("MATCH ()-[r]->() SEARCH r IN ({index} LIMIT 9) SCORE AS s RETURN r.k, s");
            let told = |g: &Graph| with_access(Some(Arc::clone(&scope)), || said(g, &q));
            assert!(told(&full).is_err_and(|e| e.contains("SEARCH") && e.contains("is refused")), "answered under {scope:?}");
            assert_eq!(told(&full), told(&bare), "`{q}` tells what the graph holds under {scope:?}");
        }
    }
}

/// A SESSION THAT MAY ONLY LOOK A PROPERTY UP is answered an equality on it
/// from the blind index, which holds a node's rows and a relationship's
/// apart: asked for a node's, a relationship's equality finds nothing.
#[test]
fn an_equality_on_an_encrypted_property_of_a_hit_is_looked_up_as_a_relationships() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut columns = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    columns.columns.insert(
        "code".into(),
        ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(columns).expect("encrypt");
    let ask = |search: &[&str], q: &str| {
        let grants = ColumnGrants { decrypt: BTreeSet::new(), search: search.iter().map(|s| s.to_string()).collect() };
        g.with_columns(&grants, || said(&g, q)).expect("keys").0
    };
    let setup = "CREATE (a:Depot), (b:Depot), (c:Depot), (a)-[:SENT {k: 1, note: 'late', code: 'x7'}]->(b), \
                 (b)-[:SENT {k: 2, note: 'late', code: 'y8'}]->(c)";
    ask(&[], setup).expect("the relationships");
    ask(&[], "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]").expect("the index");
    let q = "MATCH ()-[r:SENT]->() SEARCH r IN (FULLTEXT INDEX notes FOR 'late' LIMIT 9) WHERE r.code = 'y8' RETURN r.k";
    assert_eq!(ask(&["code"], q), Ok(vec![vec![Value::Int(2)]]), "a hit's equality is looked up otherwise than a relationship's");
    assert!(ask(&[], q).is_err(), "answered without SEARCH on it");
}
