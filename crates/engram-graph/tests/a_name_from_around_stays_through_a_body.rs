//! A name from around a body stays through all of it: what `CALL (x) { … }` lists and every name around an EXISTS, a COUNT
//! or a COLLECT can be read after a WITH that doesn't hand it on, as in Neo4j 5. It is one value for the body, and is so
//! until the body makes it anew. What a body takes in by the WITH that begins it goes with the next.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

fn run(g: &Graph, q: &str) -> Result<Rows, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

/// Three `:P` with an `a` of 1, 1 and 2, and none.
fn graphs() -> [(&'static str, Graph); 2] {
    let new = || Graph::new(Store::new(), Realm(1), Namespace(1));
    let full = new();
    run(&full, "CREATE (:P {a: 1, b: 2}), (:P {a: 1, b: 3}), (:P {a: 2, b: 4})").expect("seed");
    [("with nodes", full), ("empty", new())]
}

/// The rows of a list of lists, written as Cypher writes them.
fn rows(g: &Graph, literal: &str) -> Rows {
    let list = run(g, &format!("RETURN {literal} AS v")).expect("a literal").remove(0).remove(0);
    let Value::List(rows) = list else { panic!("`{literal}` is no list") };
    rows.iter()
        .map(|r| match r {
            Value::List(row) => row.iter().cloned().collect(),
            other => panic!("`{literal}`: {other:?}"),
        })
        .collect()
}

/// Each body read behind a WITH, streamed and by column, and in a statement that writes, which holds each clause's rows.
fn each(cases: &[(&str, &str, &str)]) {
    for (how, g) in graphs() {
        for (src, over_rows, over_none) in cases {
            let want = rows(&g, if how == "empty" { over_none } else { over_rows });
            for (columnar, before) in [(false, ""), (true, ""), (true, "CREATE (:Mark) WITH 1 AS one ")] {
                g.set_columnar_scans(columnar);
                let q = format!("{before}{src}");
                assert_eq!(run(&g, &q), Ok(want.clone()), "a name stays, {how}, columnar {columnar}: `{q}`");
            }
        }
    }
}

#[test]
fn what_a_call_lists_is_read_behind_a_with() {
    each(&[
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n.a AS a RETURN sum(a) + i AS x } RETURN i, x",
            "[[1, 5], [2, 6]]",
            "[[1, 1], [2, 2]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (*) { MATCH (n:P) WITH n.b AS b WHERE b > i + 1 RETURN count(b) AS x } RETURN i, x",
            "[[1, 2], [2, 1]]",
            "[[1, 0], [2, 0]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH DISTINCT n.a AS a RETURN sum(a + i) AS x } RETURN i, x",
            "[[1, 5], [2, 7]]",
            "[[1, 0], [2, 0]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n.b AS b ORDER BY b DESC SKIP 1 LIMIT 1 RETURN b + i AS x } \
             RETURN i, x",
            "[[1, 4], [2, 5]]",
            "[]",
        ),
        // Past more than one, and into a body in it.
        (
            "UNWIND [1, 2] AS i CALL (i) { WITH 5 AS a WITH a + 1 AS b CALL (i, b) { WITH b AS c RETURN c + i AS y } \
             RETURN y AS x } RETURN i, x",
            "[[1, 7], [2, 8]]",
            "[[1, 7], [2, 8]]",
        ),
    ]);
}

/// A WITH that aggregates and has no column to group by gives its one row over nothing too, and the name with it.
#[test]
fn it_is_there_behind_an_aggregate_over_none() {
    each(&[
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c RETURN c + i AS x } RETURN i, x",
            "[[1, 4], [2, 5]]",
            "[[1, 1], [2, 2]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH DISTINCT count(n) AS c RETURN c + i AS x } RETURN i, x",
            "[[1, 4], [2, 5]]",
            "[[1, 1], [2, 2]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c WHERE c < i RETURN i AS x } RETURN i, x",
            "[]",
            "[[1, 1], [2, 2]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c ORDER BY c + i LIMIT 1 RETURN c + i AS x } \
             RETURN i, x",
            "[[1, 4], [2, 5]]",
            "[[1, 1], [2, 2]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c SKIP 1 RETURN c + i AS x } RETURN i, x",
            "[]",
            "[]",
        ),
        // With a column to group by there is no row over nothing.
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n.a AS a, count(*) AS c ORDER BY a LIMIT 1 \
             RETURN c + i AS x } RETURN i, x",
            "[[1, 3], [2, 4]]",
            "[]",
        ),
        // And past two of them.
        (
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c WITH max(c) AS m RETURN m + i AS x } RETURN i, x",
            "[[1, 4], [2, 5]]",
            "[[1, 1], [2, 2]]",
        ),
    ]);
}

#[test]
fn a_subquery_expression_reads_what_is_around_it_all_through() {
    each(&[
        (
            "UNWIND [1, 2] AS i RETURN i, COUNT { MATCH (n:P) WITH n.a AS a WHERE a > i - 1 RETURN a } AS x",
            "[[1, 3], [2, 1]]",
            "[[1, 0], [2, 0]]",
        ),
        (
            "UNWIND [1, 2] AS i RETURN i, COLLECT { MATCH (n:P) WITH max(n.b) AS b RETURN coalesce(b, 0) + i } AS x",
            "[[1, [5]], [2, [6]]]",
            "[[1, [1]], [2, [2]]]",
        ),
        ("UNWIND [1, 2] AS i WITH i WHERE EXISTS { WITH 2 AS a WHERE a = i RETURN a } RETURN i", "[[2]]", "[[2]]"),
        // The name of the column itself is none from around.
        ("RETURN COUNT { WITH 1 AS a MATCH (m:P) RETURN m } AS m", "[[3]]", "[[0]]"),
        // A node around it, in a pattern behind the WITH.
        (
            "MATCH (n:P) WHERE EXISTS { WITH 2 AS two MATCH (n) WHERE n.a = two RETURN n } RETURN n.b AS x",
            "[[4]]",
            "[]",
        ),
    ]);
}

/// From where the body makes it anew the name is the body's own, no value from around, and no column to stand beside an
/// aggregate.
#[test]
fn one_made_anew_is_the_bodys_own_from_there() {
    each(&[
        (
            "UNWIND [1, 2] AS i CALL (i) { WITH 1 AS a WITH a, 7 AS i RETURN a + i AS x } RETURN i, x",
            "[[1, 8], [2, 8]]",
            "[[1, 8], [2, 8]]",
        ),
        (
            "UNWIND [1, 2] AS i CALL (i) { WITH 1 AS a UNWIND [3, 4] AS i RETURN sum(i) AS x } RETURN i, x",
            "[[1, 7], [2, 7]]",
            "[[1, 7], [2, 7]]",
        ),
        // Read once more before it is.
        (
            "UNWIND [1, 2] AS i CALL (i) { WITH 1 AS a WITH a, i * 10 AS i WITH a, i RETURN a + i AS x } RETURN i, x",
            "[[1, 11], [2, 21]]",
            "[[1, 11], [2, 21]]",
        ),
    ]);
    let [(_, g), _] = graphs();
    // The rule of columns beside an aggregate, with the name from around and with the body's own.
    let around = "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n RETURN count(n) + i AS x } RETURN i, x";
    assert_eq!(run(&g, around), Ok(rows(&g, "[[1, 4], [2, 5]]")), "a name stays: `{around}`");
    let own = "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n, n.a AS i RETURN count(n) + i AS x } RETURN i, x";
    let e = run(&g, own).expect_err("the body's own beside an aggregate");
    assert!(e.contains("AmbiguousAggregationExpression"), "made anew: `{own}`: {e}");
    // Let go of, it is gone: read by a clause behind, and by the WHERE of the WITH that lets go of it, which hands on what is
    // from around and nothing else.
    for body in [
        "WITH a RETURN a + i AS x",
        "WITH a WHERE i > 5 RETURN a + i AS x",
        "WITH count(a) AS c WHERE i > 5 RETURN c AS x",
    ] {
        let gone = format!("UNWIND [1, 2] AS i CALL (i) {{ WITH 1 AS a WITH a, 7 AS i {body} }} RETURN i, x");
        match run(&g, &gone) {
            Err(e) => assert!(e.contains("`i`"), "`{gone}`: {e}"),
            Ok(rows) => panic!("made anew, and let go of: `{gone}`: {rows:?}"),
        }
    }
}

#[test]
fn what_a_with_took_in_goes_with_the_next() {
    let [(_, g), _] = graphs();
    let q = "UNWIND [1, 2] AS i CALL { WITH i WITH 1 AS a RETURN a + i AS x } RETURN i, x";
    let e = run(&g, q).expect_err(q);
    assert!(e.contains("`i`"), "`{q}`: {e}");
}

/// A node from around is written to behind an aggregate over nothing, as it stands by then.
#[test]
fn a_body_that_writes_has_the_node_as_it_stands() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:H {k: 1, v: 0}), (:H {k: 2, v: 0}), (:P {a: 1})").expect("seed");
    run(&g, "MATCH (h:H) CALL (h) { MATCH (n:P) WHERE n.a = h.k WITH count(n) AS c SET h.c = c }")
        .expect("a count each");
    let q = "MATCH (h:H) RETURN h.k AS k, h.c AS c ORDER BY k";
    assert_eq!(run(&g, q), Ok(rows(&g, "[[1, 1], [2, 0]]")));
    // Written to before the rows were lost.
    let q = "MATCH (h:H) CALL (h) { SET h.v = h.k * 10 WITH h MATCH (n:Nobody) WITH count(n) AS c RETURN h.v + c AS x } \
             RETURN h.k AS k, x ORDER BY k";
    assert_eq!(run(&g, q), Ok(rows(&g, "[[1, 10], [2, 20]]")), "the node as it stands: `{q}`");
}

/// A statement handed over as a text is read from that text, wherever it is run.
#[test]
fn a_statement_run_from_its_text_is_the_same() {
    let [(_, g), _] = graphs();
    let body = "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c RETURN c + i AS x } RETURN x ORDER BY x";
    let want = rows(&g, "[[4], [5]]");
    assert_eq!(run(&g, body), Ok(want.clone()));
    let q = format!("CALL engram.snapshot.run('eg:{}', '{body}') YIELD value RETURN value.x AS x", g.commit_point());
    assert_eq!(run(&g, &q), Ok(want), "`{q}`");
}

/// Many names through many WITHs, well within what may be handed on.
#[test]
fn many_names_stay_through_many_withs() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let names: Vec<String> = (0..100).map(|i| format!("x{i}")).collect();
    let given: Vec<String> = names.iter().map(|x| format!("1 AS {x}")).collect();
    let q = format!(
        "WITH {} CALL (*) {{ {}RETURN {} AS s }} RETURN s",
        given.join(", "),
        "WITH 1 AS a ".repeat(60),
        names.join(" + ")
    );
    assert_eq!(run(&g, &q), Ok(vec![vec![Value::Int(100)]]));
}

/// The item nobody wrote is told of in no error and gives no column.
#[test]
fn what_was_added_is_not_told_of() {
    let [(_, g), _] = graphs();
    let star = "UNWIND [1] AS i CALL (i) { WITH 5 AS b, 4 AS a WHERE a > i RETURN * } RETURN *";
    let stmt = parse_statement(star).expect("parses");
    let r = run_query(&g, &stmt, BTreeMap::new()).expect(star);
    assert_eq!(r.columns, ["a", "b", "i"]);
    let one = "UNWIND [1] AS i RETURN COUNT { WITH 5 AS b WHERE b > i RETURN * } AS x";
    assert_eq!(run(&g, one), Ok(rows(&g, "[[1]]")));
    let e = run(&g, "UNWIND ['a'] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c RETURN c - i AS x } RETURN x")
        .expect_err("a text taken from a number");
    assert!(!e.contains("CASE") && !e.contains("count("), "{e}");
}

// ── What a session may do with it ───────────────────────────────────────

/// Two `:P`, each with a `pay` that no session may compare and a `mail` that one may search by.
fn sealed() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("a tenant's key");
    let mut catalog = ColumnCatalog::default();
    for (name, mode) in [("pay", Mode::Randomized), ("mail", Mode::Searchable)] {
        let key = ring.create_column_key(Realm(7), 1).expect("a column's key");
        let def = ColumnDef { mode, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
        catalog.columns.insert(name.to_string(), def);
    }
    g.set_columns(catalog).expect("columns");
    let made = "CREATE (:P {name: 'ann', pay: 100, mail: 'a@x'}), (:P {name: 'bob', pay: 250, mail: 'b@x'})";
    asked(&g, &ColumnGrants::default(), made).expect("seed");
    g
}

fn asked(g: &Graph, may: &ColumnGrants, q: &str) -> Result<Rows, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let run = || run_query(g, &stmt, BTreeMap::new());
    g.with_columns(may, run).expect("the keys").0.map(|r| r.rows).map_err(|e| e.to_string())
}

/// AN ENCRYPTED PROPERTY IS HELD AS WHERE THE WITH HANDS IT ON BY HAND. Each body twice, the name read behind a WITH that
/// lets go of it and behind one that is written with it: to one who may decrypt, one who may only search and one who may
/// neither, the same rows or the same refusal.
#[test]
fn an_encrypted_property_is_held_as_by_a_with_that_hands_it_on() {
    let g = sealed();
    let names = |of: &[&str]| of.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    let sessions = [
        ("may decrypt", ColumnGrants { decrypt: names(&["pay", "mail"]), search: names(&["mail"]) }),
        ("may search", ColumnGrants { decrypt: names(&[]), search: names(&["mail"]) }),
        ("may neither", ColumnGrants::default()),
    ];
    let node = "MATCH (p:P) CALL (p) { ";
    let value = |k: &str| format!("MATCH (p:P) WITH p.name AS name, p.{k} AS v CALL (v) {{ ");
    let end = " } RETURN x ORDER BY x";
    let mut told = BTreeSet::new();
    for (head, dropped, by_hand, tail) in [
        // The node, and its properties behind the WITH.
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "RETURN p.name AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "RETURN p.pay IS NULL AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "WITH p WHERE p.mail = 'a@x' RETURN p.name AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "WITH p WHERE p.pay = 100 RETURN p.name AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "WITH p WHERE p.mail > 'a' RETURN p.name AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "RETURN size(keys(p)) AS x"),
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "RETURN toString(p.pay) AS x"),
        // Behind one that aggregates, and one that tells its rows apart.
        (node.to_string(), "MATCH (n:P) WITH count(n) AS c", "MATCH (n:P) WITH count(n) AS c, p", "RETURN p.name AS x"),
        (
            node.to_string(),
            "MATCH (n:P) WITH count(n) AS c",
            "MATCH (n:P) WITH count(n) AS c, p",
            "WITH p WHERE p.mail = 'a@x' RETURN p.name AS x",
        ),
        (
            node.to_string(),
            "MATCH (n:P) WITH count(n) AS c",
            "MATCH (n:P) WITH count(n) AS c, p",
            "RETURN p.pay + c AS x",
        ),
        (
            node.to_string(),
            "UNWIND [1, 1] AS b WITH DISTINCT b",
            "UNWIND [1, 1] AS b WITH DISTINCT b, p",
            "RETURN p.mail = 'a@x' AS x",
        ),
        // The value itself.
        (value("mail"), "WITH 1 AS a", "WITH 1 AS a, v", "RETURN v = 'a@x' AS x"),
        (value("mail"), "WITH 1 AS a", "WITH 1 AS a, v", "WITH v WHERE v STARTS WITH 'a' RETURN 1 AS x"),
        (
            value("mail"),
            "MATCH (n:P) WITH count(n) AS c",
            "MATCH (n:P) WITH count(n) AS c, v",
            "RETURN c + size(v) AS x",
        ),
        (value("pay"), "WITH 1 AS a", "WITH 1 AS a, v", "WITH v WHERE v = 100 RETURN 1 AS x"),
        (
            value("pay"),
            "MATCH (n:P) WITH count(n) AS c",
            "MATCH (n:P) WITH count(n) AS c, v",
            "RETURN c AS x, v IS NULL AS y",
        ),
        (
            value("pay"),
            "UNWIND [1, 1] AS b WITH DISTINCT b",
            "UNWIND [1, 1] AS b WITH DISTINCT b, v",
            "RETURN v IS NULL AS x",
        ),
        // Into an ordinary property.
        (node.to_string(), "WITH 1 AS a", "WITH 1 AS a, p", "SET p.copy = p.pay RETURN 1 AS x"),
        (
            value("mail"),
            "MATCH (n:P) WITH count(n) AS c",
            "MATCH (n:P) WITH count(n) AS c, v",
            "CREATE (:Q {k: v}) RETURN 1 AS x",
        ),
    ] {
        for (who, may) in &sessions {
            let a = asked(&g, may, &format!("{head}{dropped} {tail}{end}"));
            let b = asked(&g, may, &format!("{head}{by_hand} {tail}{end}"));
            assert_eq!(a, b, "one who {who}, `{dropped}` and `{by_hand}`: `{tail}`");
            told.insert((*who, a.is_ok()));
        }
    }
    assert_eq!(told.len(), 6, "the premise: each session is answered some and refused some: {told:?}");
}
