//! A hidden index or constraint is answered as a missing one (remediation
//! plan M10's follow-up). `SHOW INDEXES` and `SHOW CONSTRAINTS` leave out an
//! entry over a label or relationship type the session cannot see, or a
//! property it may not read (M8), but a statement naming one by its name was
//! answered differently from a statement naming nothing: a full-text or vector
//! query over it was refused as forbidden where an unknown name is "no such
//! index", a query of the wrong kind said which kind it was, and `DROP INDEX`
//! or `DROP CONSTRAINT` dropped it. A session that guessed a name learnt that
//! it exists, and changed what it could not see.
//!
//! Each statement here runs under one scope on two graphs that differ only in
//! the hidden entries: one holds them, the other never did. Every surface that
//! names an index or constraint answers the two alike, byte for byte — the
//! same error, which is its code, and the same message, or the same rows —
//! and the hidden entries are all still there afterwards.
//!
//! A `DROP INDEX` deletes the definition it checked: an index declared hidden
//! under the same name by another session, between the check and the delete,
//! is left in place.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::schema::set_drop_index_race_hook_for_test;
use engram_graph::{AccessScope, Graph, IndexDef, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// The whole answer, as the client would be told it: the rows, or the error's
/// kind — which decides its code — and its message.
fn answer(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    format!("{:?}", with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new())).map(|r| r.rows))
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new()))
        .unwrap_or_else(|e| panic!("`{src}`: {e}"))
        .rows
}

/// The entries every graph holds: nothing the scopes below hide.
const OPEN: &[&str] = &[
    "CREATE FULLTEXT INDEX bios FOR (n:Person) ON EACH [n.bio]",
    "CREATE VECTOR INDEX looks FOR (n:Person) ON (n.look)",
    "CREATE CONSTRAINT c_person_k FOR (n:Person) REQUIRE n.k IS UNIQUE",
];

/// The entries only one graph holds, each hidden by a scope below: over a
/// denied property, among others too, as a vector index's filter column, on
/// relationships; over a hidden label or relationship type.
const HIDDEN: &[&str] = &[
    "CREATE FULLTEXT INDEX diaries FOR (n:Person) ON EACH [n.bio, n.diary]",
    "CREATE VECTOR INDEX faces FOR (n:Person) ON (n.face)",
    "CREATE VECTOR INDEX looks_by_pay FOR (n:Person) ON (n.look) WITH [n.salary]",
    "CREATE VECTOR INDEX knows_fees FOR ()-[r:KNOWS]-() ON r.fees",
    "CREATE SPARSE INDEX diary_terms FOR (n:Person) ON (n.terms)",
    "CREATE FULLTEXT INDEX secret_files FOR (n:Secret) ON EACH [n.bio]",
    "CREATE INDEX secret_code FOR (n:Secret) ON (n.code)",
    "CREATE INDEX covert_since FOR ()-[r:COVERT]-() ON (r.since)",
    "CREATE CONSTRAINT c_pay FOR (n:Person) REQUIRE n.salary IS UNIQUE",
    // Over another property than `secret_code`'s: a constraint over a schema
    // a range index of another name covers is refused, as Neo4j refuses it
    // (ledger L-2185).
    "CREATE CONSTRAINT c_secret FOR (n:Secret) REQUIRE n.serial IS UNIQUE",
];

const HIDDEN_INDEXES: &[&str] = &[
    "covert_since",
    "diaries",
    "diary_terms",
    "faces",
    "knows_fees",
    "looks_by_pay",
    "secret_code",
    "secret_files",
];

const HIDDEN_CONSTRAINTS: &[&str] = &["c_pay", "c_secret"];

/// Four people who know one another in a ring, and a secret: the same data
/// whether or not the hidden entries are declared over it.
fn graph(hidden: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let ddl = OPEN.iter().chain(if hidden { HIDDEN } else { &[] });
    for q in ddl.copied().chain([
        "UNWIND range(0, 3) AS i CREATE (:Person {k: i, bio: 'rides a bike', diary: 'owes money', salary: 10 * i, \
           look: [1.0, toFloat(i)], face: [toFloat(i), 1.0], terms: engram.sparse([1, 2], [1.0, toFloat(i) + 1.0])})",
        "UNWIND range(0, 3) AS i MATCH (a:Person {k: i}), (b:Person {k: (i + 1) % 4}) \
           CREATE (a)-[:KNOWS {fees: [toFloat(i), 1.0]}]->(b)",
        "CREATE (s:Secret {code: 1, bio: 'rides a bike'})-[:COVERT {since: 2020}]->(:Person {k: 9})",
    ]) {
        ok(&g, None, q);
    }
    g
}

/// The names a listing answers.
fn names(rows: &[Vec<Value>]) -> BTreeSet<String> {
    rows.iter()
        // `id`, which is null, stands first.
        .map(|r| match &r[1] {
            Value::Str(s) => s.clone(),
            other => panic!("a name column holding {other:?}"),
        })
        .collect()
}

/// Every statement that names an index or constraint, as `(scope, statement)`.
fn surfaces() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = [
        // The query procedures, over an index the scope hides, and of the
        // wrong kind for it.
        "CALL db.index.fulltext.queryNodes('diaries', 'bike') YIELD node RETURN count(node)",
        "CALL db.index.fulltext.queryNodes('faces', 'bike') YIELD node RETURN count(node)",
        "CALL db.index.vector.queryNodes('faces', 2, [1.0, 1.0]) YIELD node RETURN count(node)",
        "CALL db.index.vector.queryNodes('looks_by_pay', 2, [1.0, 1.0]) YIELD node RETURN count(node)",
        "CALL db.index.vector.queryNodes('diaries', 2, [1.0, 1.0]) YIELD node RETURN count(node)",
        "CALL db.index.vector.queryNodes('knows_fees', 2, [1.0, 1.0]) YIELD node RETURN count(node)",
        "CALL db.index.vector.queryRelationships('knows_fees', 2, [1.0, 1.0]) YIELD relationship \
         RETURN count(relationship)",
        "CALL db.index.vector.queryRelationships('faces', 2, [1.0, 1.0]) YIELD relationship \
         RETURN count(relationship)",
        "CALL engram.vector.search('faces', 2, [1.0, 1.0]) YIELD id RETURN count(id)",
        "CALL engram.vector.search('looks_by_pay', 2, [1.0, 1.0], {filter: {salary: 10}}) YIELD id RETURN count(id)",
        "CALL engram.vector.search('looks_by_pay', 2, [1.0, 1.0], {space: 'pictures'}) YIELD id RETURN count(id)",
        "CALL engram.fulltext.search('diaries', 'bike') YIELD node RETURN count(node)",
        "CALL engram.fulltext.search('faces', 'bike') YIELD node RETURN count(node)",
        "CALL engram.sparse.search('diary_terms', {`1`: 1.0}, 2) YIELD node RETURN count(node)",
        "CALL engram.sparse.search('diaries', {`1`: 1.0}, 2) YIELD node RETURN count(node)",
        "CALL engram.search.hybrid({sources: [{name: 'd', vector: {index: 'faces', query: [1.0, 1.0], k: 2}}]}) \
         YIELD node RETURN count(node)",
        "CALL engram.search.hybrid({sources: [{name: 't', fulltext: {index: 'diaries', query: 'bike', k: 2}}]}) \
         YIELD node RETURN count(node)",
        // The SEARCH clause, which a scope that denies a property refuses
        // whatever it names.
        "MATCH (n:Person) SEARCH n IN (VECTOR INDEX faces FOR [1.0, 1.0] LIMIT 2) RETURN count(n)",
        // Dropping one, which must also leave it in place.
        "DROP INDEX diaries",
        "DROP INDEX diaries IF EXISTS",
        "DROP INDEX looks_by_pay",
        "DROP INDEX knows_fees",
        "DROP INDEX diary_terms",
        "DROP CONSTRAINT c_pay",
        "DROP CONSTRAINT c_pay IF EXISTS",
        // A listing filtered by its name.
        "SHOW INDEXES YIELD name WHERE name = 'diaries' RETURN name",
        "SHOW INDEXES YIELD name, properties WHERE 'salary' IN properties RETURN name",
        "SHOW VECTOR INDEXES YIELD name WHERE name STARTS WITH 'face' RETURN name",
        "SHOW CONSTRAINTS YIELD name WHERE name = 'c_pay' RETURN name",
    ]
    .into_iter()
    .map(|q| ("denied properties", q.to_string()))
    .collect();
    // A session that sees no secret and no covert relationship: the
    // procedures are refused it whatever they name, and the schema
    // statements are held as above.
    for q in [
        "CALL db.index.fulltext.queryNodes('secret_files', 'bike') YIELD node RETURN count(node)",
        "DROP INDEX secret_files",
        "DROP INDEX secret_code",
        "DROP INDEX secret_code IF EXISTS",
        "DROP INDEX covert_since",
        "DROP CONSTRAINT c_secret",
        "DROP CONSTRAINT c_secret IF EXISTS",
        "SHOW INDEXES YIELD name WHERE name = 'secret_code' RETURN name",
        "SHOW INDEXES YIELD name, labelsOrTypes WHERE 'COVERT' IN labelsOrTypes RETURN name",
        "SHOW CONSTRAINTS YIELD name WHERE name = 'c_secret' RETURN name",
    ] {
        out.push(("hidden labels and types", q.to_string()));
    }
    out
}

#[test]
fn a_hidden_index_and_a_missing_index_are_refused_alike() {
    let props = Arc::new(AccessScope {
        denied_props: set(&["diary", "face", "salary", "fees", "terms"]),
        ..AccessScope::default()
    });
    let rows = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        denied_props: BTreeSet::new(),
    });
    let scope = |which: &str| if which == "denied properties" { &props } else { &rows };

    // The premise: with no scope, the graph holding them lists every hidden
    // entry and answers a query over each kind of hidden index.
    let held = graph(true);
    let all = names(&ok(&held, None, "SHOW INDEXES"));
    assert!(HIDDEN_INDEXES.iter().all(|n| all.contains(*n)), "{all:?}");
    let all = names(&ok(&held, None, "SHOW CONSTRAINTS"));
    assert!(HIDDEN_CONSTRAINTS.iter().all(|n| all.contains(*n)), "{all:?}");
    for q in [
        "CALL db.index.fulltext.queryNodes('diaries', 'money') YIELD node RETURN count(node)",
        "CALL db.index.vector.queryNodes('faces', 2, [1.0, 1.0]) YIELD node RETURN count(node)",
        "CALL db.index.vector.queryRelationships('knows_fees', 2, [1.0, 1.0]) YIELD relationship \
         RETURN count(relationship)",
        "CALL engram.sparse.search('diary_terms', {`1`: 1.0}, 2) YIELD node RETURN count(node)",
    ] {
        assert_ne!(ok(&held, None, q), vec![vec![Value::Int(0)]], "`{q}` answered nothing, which proves nothing");
    }

    for (which, q) in surfaces() {
        let s = scope(which);
        // A graph of each per statement: a drop that went through must not
        // leave the next statement a graph without the entry.
        let (held, never) = (graph(true), graph(false));
        let (hidden, missing) = (answer(&held, Some(s), &q), answer(&never, Some(s), &q));
        assert_eq!(hidden, missing, "under {which}, `{q}` answers a hidden entry unlike a missing one");
        let indexes = names(&ok(&held, None, "SHOW INDEXES"));
        let constraints = names(&ok(&held, None, "SHOW CONSTRAINTS"));
        for n in HIDDEN_INDEXES {
            assert!(indexes.contains(*n), "under {which}, `{q}` dropped the hidden index `{n}`");
        }
        for n in HIDDEN_CONSTRAINTS {
            assert!(constraints.contains(*n), "under {which}, `{q}` dropped the hidden constraint `{n}`");
        }
    }

    // The control: what the scope does not hide is answered, dropped and
    // listed as before, under the same scopes.
    let held = graph(true);
    assert_eq!(
        ok(&held, Some(&props), "CALL db.index.fulltext.queryNodes('bios', 'bike') YIELD node RETURN count(node)"),
        vec![vec![Value::Int(4)]]
    );
    assert_eq!(
        ok(&held, Some(&props), "SHOW INDEXES YIELD name WHERE name = 'looks' RETURN name"),
        vec![vec![Value::Str("looks".into())]]
    );
    ok(&held, Some(&props), "DROP INDEX looks");
    ok(&held, Some(&rows), "DROP CONSTRAINT c_person_k");
    let indexes = names(&ok(&held, None, "SHOW INDEXES"));
    assert!(!indexes.contains("looks"), "{indexes:?}");
    assert!(names(&ok(&held, None, "SHOW CONSTRAINTS")).iter().all(|n| n != "c_person_k"));
    // And with no scope a hidden one is dropped.
    ok(&held, None, "DROP INDEX diaries");
    ok(&held, None, "DROP CONSTRAINT c_pay");
    assert!(!names(&ok(&held, None, "SHOW INDEXES")).contains("diaries"));
    assert!(!names(&ok(&held, None, "SHOW CONSTRAINTS")).contains("c_pay"));
}

/// A scoped `DROP INDEX x` checks that its scope sees `x`, then deletes it.
/// Between the two, another session drops `x` and declares the name again
/// over what the scope hides: a hidden label, a denied property. The drop
/// must take the index it checked, or nothing, and leave the one declared
/// after it. The other session is a thread of its own, started at that point
/// by the race hook, and given time to land there if nothing holds it off.
#[test]
#[allow(clippy::disallowed_methods)]
fn an_index_declared_hidden_between_a_drop_indexs_check_and_its_delete_survives() {
    let scope = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility::all(),
        denied_props: set(&["salary"]),
    });
    for (redeclared, def) in [
        (
            "CREATE INDEX x FOR (n:Secret) ON (n.code)",
            IndexDef::Range { label: "Secret".into(), props: vec!["code".into()], on_relationships: false },
        ),
        (
            "CREATE INDEX x FOR (n:Person) ON (n.salary)",
            IndexDef::Range { label: "Person".into(), props: vec!["salary".into()], on_relationships: false },
        ),
    ] {
        let g = Arc::new(Graph::new(Store::new(), Realm(7), Namespace(1)));
        ok(&g, None, "CREATE (:Person {k: 1, salary: 10}), (:Secret {code: 1})");
        ok(&g, None, "CREATE INDEX x FOR (n:Person) ON (n.k)");
        let other = Arc::clone(&g);
        let raced = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&raced);
        set_drop_index_race_hook_for_test(Some(Box::new(move |_: &Graph| {
            let (done, landed) = mpsc::channel();
            let session = std::thread::spawn(move || {
                ok(&other, None, "DROP INDEX x IF EXISTS");
                ok(&other, None, redeclared);
                let _ = done.send(());
            });
            let landed = landed.recv_timeout(Duration::from_secs(2)).is_ok();
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((landed, session));
        })));
        ok(&g, Some(&scope), "DROP INDEX x");
        let (landed, session) = raced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the hook ran between the drop's check and its delete");
        session.join().expect("the other session drops and declares `x`");
        assert_eq!(
            g.index_def("x").expect("reads"),
            Some(def),
            "`{redeclared}`, declared by another session during the drop, was dropped by a session whose \
             scope hides it"
        );
        assert!(!landed, "`{redeclared}` landed between the drop's check and its delete");
        assert!(!names(&ok(&g, Some(&scope), "SHOW INDEXES")).contains("x"), "and it is hidden");
    }
}
